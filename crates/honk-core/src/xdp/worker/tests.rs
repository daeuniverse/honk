use super::*;
use honk_netstack::wire::tcp;
use std::net::SocketAddr;
use std::sync::{Barrier, mpsc as sync_channel};

mod direct_relay;

impl Shared {
    pub(in crate::xdp) fn assert_host_charge(&self, bytes: usize) {
        assert!(
            self.slots.is_empty()
                && self.lifecycle.lock().owners.is_empty()
                && self.pool.free.lock().capacity() == 0
        );
        assert_eq!(
            bytes,
            PeerAuthority::STORAGE + size_of::<Shared>() + size_of::<CellPool>(),
            "Host-only physical owner storage"
        );
    }
}

#[test]
fn kick_gate_serializes_inflight_kick_against_close_and_does_not_block_lifecycle() {
    let (shared, _) = Shared::new(
        2,
        128,
        2,
        &MemoryBudget::new(32 << 20),
        Arc::new(true.into()),
    )
    .unwrap();
    let entered = Barrier::new(2);
    let release = Barrier::new(2);
    let (done, closed) = sync_channel::channel();
    std::thread::scope(|threads| {
        let worker = threads.spawn(|| {
            shared.slots[1]
                .kick_gate
                .with_kick(true, || {
                    entered.wait();
                    release.wait();
                    Ok(())
                })
                .unwrap()
        });
        entered.wait();
        let lifecycle_free = shared.lifecycle.try_lock().is_some();
        let closing = threads.spawn(|| {
            shared.close();
            done.send(()).unwrap();
        });
        let until = Instant::now() + Duration::from_secs(5);
        while !shared.is_closing() && Instant::now() < until {
            std::thread::yield_now();
        }
        let waiting =
            shared.is_closing() && closed.try_recv() == Err(sync_channel::TryRecvError::Empty);
        release.wait();
        worker.join().unwrap();
        closing.join().unwrap();
        assert!(
            lifecycle_free && waiting,
            "revocation must wait only on the owner kick"
        );
        closed.try_recv().unwrap();
    });
    shared.quiesce(1..2, Instant::now() + Duration::from_secs(10));
    for active in [true, false] {
        shared.slots[1]
            .kick_gate
            .with_kick(active, || panic!("revoked kick"))
            .unwrap();
    }
}

#[tokio::test]
async fn bare_thread_context_survives_single_owner_first_turn() {
    let budget = MemoryBudget::new(CAPTURE_MEMORY);
    let (shared, mut inboxes) = Shared::new(1, 128, 1, &budget, Arc::new(true.into())).unwrap();
    let config = Config::default();
    let polling = AdaptivePoll::new(polling::PollingPublication::new(&config), None);
    let plane = crate::control::tests::support::control_plane(config);
    let shutdown = plane.shutdown_intent();
    let (endpoints, owner) =
        PacketEndpoints::new(plane, vec![capture_scope(1500, 1, 16, &budget).unwrap()], 1)
            .await
            .unwrap();
    let count = tokio::runtime::Handle::current().metrics().num_workers();
    std::thread::scope(|threads| {
        threads
            .spawn(|| {
                assert!(tokio::runtime::Handle::try_current().is_err());
                let platform = ContextDigest::platform(&budget, count)
                    .expect("bare packet thread must retain platform context");
                assert_ne!(
                    platform.clone().finish(),
                    ContextDigest::platform(&budget, count + 1)
                        .unwrap()
                        .finish()
                );
                // A fixed device observation avoids making this byte-format test depend on a particular NIC.
                let info = crate::xdp::tests::member(1500, vec![]);
                let mut affinity = None;
                let local = platform
                    .clone()
                    .local(
                        0,
                        false,
                        &mut affinity,
                        std::iter::once((
                            0,
                            &info,
                            false,
                            InterfaceRole::Lan,
                            Some(&b"device-features"[..]),
                            &[][..],
                        )),
                        &[],
                    )
                    .unwrap();
                let mut worker = WorkerRuntime {
                    owner_id: 0,
                    shared,
                    devices: vec![],
                    realms: vec![],
                    endpoints: endpoints.clone(),
                    receiver: inboxes.pop().unwrap(),
                    staging: vec![],
                    pressure: Pressure::new(Instant::now()),
                    edges: WorkerEdges::default(),
                    closing: false,
                    context_revision: polling.revision(),
                    polling,
                    polling_budget: budget,
                    polling_prefix: Ok(platform),
                    tokio_workers: count,
                    host_realms_present: false,
                    polling_affinity: affinity,
                    context_recheck: false,
                    qualified_rx: 0,
                    qualification_unavailable: false,
                    shutdown,
                    rx_device: 0,
                    rx_queue: 0,
                    tx_realm: 0,
                    tx_class: 0,
                    round_cut_short: false,
                };
                worker.install_local_context(Ok(local.clone()));
                assert_eq!(
                    worker.polling.context_sha256.as_ref(),
                    Some(&local),
                    "singleton build replaced local digest"
                );
                worker
                    .poll_service(
                        &mut Context::from_waker(std::task::Waker::noop()),
                        &mut TurnBudget::native(),
                    )
                    .unwrap();
                assert_eq!(
                    worker.polling.context_sha256.as_ref(),
                    Some(&local),
                    "first turn replaced local digest"
                );
            })
            .join()
            .unwrap()
    });
    endpoints.close();
    owner.run().await.unwrap();
}

#[tokio::test]
async fn secondary_queue_fault_survives_the_admission_fence_and_quiescence() {
    use crate::xdp::tests::RX_LEDGER_DIAGNOSTIC;

    for (op, diagnostic) in [
        ("RX", RX_LEDGER_DIAGNOSTIC),
        ("CQ", "WrongState op=complete_tx addr=0x2000 phase=Free"),
    ] {
        let admission = Arc::new(AtomicBool::new(true));
        let (shared, _inboxes) =
            Shared::new(4, 128, 2, &MemoryBudget::new(32 << 20), admission.clone()).unwrap();
        let error = queue_error(
            op,
            3,
            "member-b",
            23,
            7,
            io::Error::new(io::ErrorKind::InvalidData, diagnostic),
            None,
        );
        shared.failed(3, error);
        assert!(!admission.load(Ordering::Acquire));
        let retained = poll_fn(|cx| shared.poll_quiesced(cx, 0..4))
            .await
            .unwrap_err();
        let mut terminal = Some(anyhow::anyhow!("XDP publication admission closed"));
        fold_capture_result(&mut terminal, Err(retained));
        assert_eq!(
            format!("{:#}", terminal.unwrap()),
            format!(
                "capture close also failed: XDP {op} worker=3 dev=member-b ifindex=23 qid=7: {diagnostic}: XDP publication admission closed"
            )
        );
    }
}

pub(super) fn path() -> ReturnPath {
    ReturnPath {
        realm: 1,
        device: 0,
        mac: [2; 6],
        vlan_tci: [7, 0],
        vlan_proto: [0x8100, 0],
        vlan_count: 1,
    }
}

async fn singleton_udp(
    budget: &Arc<MemoryBudget>,
    capacity: usize,
) -> (PacketRealm, PacketEndpoints, PacketEndpointOwner) {
    let (realm, mut owners) = capture_realm(1500, 1, 16, 1, 1, budget).unwrap();
    let scope = realm.owner(0).unwrap().clone();
    let plane = crate::control::tests::support::control_plane(Config::default());
    let (endpoints, supervisor) =
        PacketEndpoints::new(plane, vec![(scope, owners.pop().unwrap())], capacity)
            .await
            .unwrap();
    (realm, endpoints, supervisor)
}

#[tokio::test]
async fn physical_udp_close_during_source_validation_retires_cleanly() {
    let budget = MemoryBudget::new(CAPTURE_MEMORY);
    let (realm, endpoints, supervisor) = singleton_udp(&budget, 4).await;
    let scope = realm.owner(0).unwrap();
    let peers = PeerAuthority::test_open(&budget);
    let tuple = source(41000, None);
    let mut packet = [0; 128];
    let len = wire::udp::emit_packet(&mut packet, tuple.src, tuple.dst, b"in flight").unwrap();
    let now = Instant::now();
    let received = std::thread::scope(|threads| {
        let parsed = PhysicalPacket::parse(&packet[..len]);
        endpoints.receive_on_timed(scope, &parsed, now, now, false, |src, pending| {
            let peer = peers
                .retain(scope.scope(), src, path(), now, pending)
                .unwrap();
            threads.spawn(|| endpoints.close());
            // Close publishes admission before taking the scope lock held by this callback.
            let deadline = Instant::now() + Duration::from_secs(5);
            while !endpoints.is_closing() {
                assert!(Instant::now() < deadline, "close did not reach admission");
                std::thread::yield_now();
            }
            Some(peer)
        })
    });
    assert!(endpoints.is_closing());
    supervisor.run().await.unwrap();
    let received =
        received.expect("shutdown must refuse late UDP without failing the device owner");
    assert_eq!(received.source, Some(tuple));
    assert!(!received.taken_over && !received.qualified_rx);
}

#[tokio::test]
async fn udp_burst_reuses_a_live_peer_only_until_its_path_moves() {
    let budget = MemoryBudget::new(CAPTURE_MEMORY);
    let (shared, _inboxes) = Shared::new(1, 128, 1, &budget, Arc::new(true.into())).unwrap();
    let (realm, endpoints, supervisor) = singleton_udp(&budget, 4).await;
    let now = Instant::now();
    let src = source(41000, None);
    let mut bytes = [0; 64];
    let n = wire::udp::emit_packet(&mut bytes, src.src, src.dst, b"udp").unwrap();
    let segments = [&bytes[..n]];
    let mut checked = None;
    let mut receive = || {
        shared
            .physical_endpoint(
                &mut None,
                &endpoints,
                &realm,
                0,
                &IngressL3::new(&segments).unwrap(),
                &mut [],
                (now, now),
                path(),
                None,
                &mut checked,
                &mut IngressEdges::default(),
            )
            .unwrap()
            .source
    };
    assert_eq!(receive(), Some(src));
    let (sent, received) = sync_channel::channel();
    std::thread::scope(|threads| {
        let guard = shared.peers.slots.lock();
        threads.spawn(|| sent.send(receive()).unwrap());
        let result = received.recv_timeout(Duration::from_secs(3));
        drop(guard);
        assert_eq!(result, Ok(Some(src)));
    });
    let moved = ReturnPath {
        device: 1,
        ..path()
    };
    drop(
        shared
            .peers
            .retain(realm.scope(), src, moved, now, false)
            .unwrap(),
    );
    assert_eq!(receive(), Some(src));
    assert_eq!(shared.peers.slots.lock()[0].path, path());
    endpoints.close();
    supervisor.run().await.unwrap();
    assert_eq!(shared.peers.pin_count(0), 0);
}

#[tokio::test]
async fn physical_peer_slots_reap_across_a_hole_and_relearn() {
    use futures::FutureExt as _;

    let budget = MemoryBudget::new(CAPTURE_MEMORY);
    let (realm, endpoints, supervisor) = singleton_udp(&budget, 1).await;
    let scope = realm.owner(0).unwrap();
    let peers = PeerAuthority::test_open(&budget);
    let now = Instant::now();
    let destination = source(41000, None).dst;
    let sender = scope.datagram_sender(destination);
    let client = |host| SocketAddr::from(([192, 0, 2, host], 41000));
    let receive = |client, path| {
        let mut packet = [0; 128];
        let len = wire::udp::emit_packet(&mut packet, client, destination, b"request").unwrap();
        let parsed = PhysicalPacket::parse(&packet[..len]);
        let received = endpoints
            .receive_on_timed(scope, &parsed, now, now, false, |src, pending| {
                peers.retain(scope.scope(), src, path, now, pending)
            })
            .unwrap();
        assert_eq!(received.source.unwrap().src, client);
        received.taken_over
    };
    let reply = |client| {
        let sent = sender
            .send_to(b"reply", client)
            .now_or_never()
            .unwrap()
            .unwrap();
        assert_eq!(sent, 5);
        let output = scope.next_output().now_or_never().unwrap().unwrap();
        assert_eq!(
            wire::packet_addresses(output.packet()).unwrap().1,
            client.ip()
        );
        output
    };

    // The pending initializer owns the only UDP endpoint through this synchronous packet script.
    // The other peers therefore depend on their exported frames to retain their realm slots.
    assert!(receive(client(1), path()));
    assert!(scope.retains_source(client(1).ip()));
    let mut frames: Vec<_> = (2..=17)
        .map(|host| {
            let frame = reply(client(host));
            assert!(!receive(client(host), path()));
            frame
        })
        .collect();
    let high = client(17);
    frames.remove(0).release();
    assert!(scope.peer_hold(client(2).ip()).is_none());
    let old_reply = reply(high);
    frames.pop().unwrap().release();
    assert_eq!(old_reply.peer_hold().unwrap().original_path(), path());

    for device in [1, 2] {
        let moved = ReturnPath { device, ..path() };
        assert!(!receive(high, moved));
        assert_eq!(scope.peer_hold(high.ip()).unwrap().original_path(), moved);
    }
    assert_eq!(old_reply.peer_hold().unwrap().original_path(), path());
    let high_slot = peers
        .slots
        .lock()
        .iter()
        .position(|peer| peer.address == high.ip())
        .unwrap();
    let high_holds = peers.pin_count(high_slot);
    assert_eq!(high_holds, 2, "one realm slot and one exported reply");

    let newcomer = client(18);
    let reused = reply(newcomer);
    assert!(!receive(newcomer, path()));
    assert!(scope.peer_hold(newcomer.ip()).is_some());
    assert_eq!(
        scope.peer_hold(high.ip()).unwrap().original_path().device,
        2
    );
    old_reply.release();
    assert!(scope.peer_hold(high.ip()).is_none());
    drop(frames);
    reused.release();
    for host in 2..=18 {
        assert!(scope.peer_hold(client(host).ip()).is_none());
    }

    let keep = reply(high);
    let relearned = ReturnPath {
        device: 3,
        ..path()
    };
    assert!(!receive(high, relearned));
    let output = reply(high);
    assert_eq!(output.peer_hold().unwrap().original_path(), relearned);
    drop((keep, output));
    assert!(scope.peer_hold(high.ip()).is_none());

    endpoints.close();
    supervisor.run().await.unwrap();
}

#[test]
fn peer_identity_uses_logical_realm_not_member_or_priority() {
    let first = path();
    let mut next = first;
    next.device = 1;
    next.vlan_tci[0] |= 0xa000;
    assert!(first.same_identity(next));
    next.realm += 1;
    assert!(!first.same_identity(next));
}

pub(super) fn source(port: u16, flags: Option<u8>) -> honk_netstack::ValidatedSource {
    honk_netstack::ValidatedSource {
        src: SocketAddr::from(([192, 0, 2, 1], port)),
        dst: SocketAddr::from(([198, 51, 100, 1], 443)),
        protocol: if flags.is_some() {
            wire::PROTO_TCP
        } else {
            wire::PROTO_UDP
        },
        tcp_flags: flags,
    }
}

impl Shared {
    pub(in crate::xdp) fn peer_last_seen(
        &self,
        scope: ScopeId,
        address: IpAddr,
    ) -> Option<Instant> {
        self.peers
            .slots
            .lock()
            .iter()
            .find(|p| p.scope == scope && p.address == address)
            .map(|p| p.last_seen)
    }

    pub(in crate::xdp) fn fill_quiescent(&self, scope: ScopeId, now: Instant) -> PeerHold {
        let start = self.peer_count();
        let mut added = (start..PEERS).map(|n| {
            let mut udp = source(41000, None);
            udp.src
                .set_ip(std::net::Ipv4Addr::from(0xc633_0000 + n as u32).into());
            let seen = now + Duration::from_secs(u64::from(n != start));
            self.peers.retain(scope, udp, path(), seen, false).unwrap()
        });
        let oldest = added.next().unwrap();
        added.for_each(drop);
        oldest
    }
}

#[test]
fn non_unicast_sources_do_not_acquire_a_peer_slot() {
    let budget = MemoryBudget::new(PeerAuthority::STORAGE);
    let peers = PeerAuthority::test_open(&budget);
    for (address, mac) in [
        ("0.0.0.0", [2; 6]),
        ("::", [2; 6]),
        ("224.0.0.1", [2; 6]),
        ("ff02::1", [2; 6]),
        ("192.0.2.1", [1; 6]),
        ("192.0.2.1", [0xff; 6]),
    ] {
        let mut udp = source(41000, None);
        udp.src.set_ip(address.parse().unwrap());
        assert!(
            peers
                .retain(
                    ScopeId::HOST,
                    udp,
                    ReturnPath { mac, ..path() },
                    Instant::now(),
                    false
                )
                .is_none()
        );
        assert!(peers.slots.lock().is_empty());
    }
}

#[test]
fn udp_burst_and_directory_exhaustion_have_distinct_drop_counts() {
    let budget = MemoryBudget::new(CAPTURE_MEMORY);
    let (realm, _owners) = capture_realm(1500, 64, 16, 2, 2, &budget).unwrap();
    let (shared, mut inboxes) = Shared::new(2, 1600, 4, &budget, Arc::new(true.into())).unwrap();
    let diagnostics = Diagnostics::new(&budget, 2, 0, std::iter::empty()).unwrap();
    shared.diagnostics.set(diagnostics.clone()).unwrap();
    let client = (10000..20000)
        .map(|port| SocketAddr::from(([192, 0, 2, 1], port)))
        .find(|c| realm.worker_for_udp(*c) == 1)
        .unwrap();
    let dst = SocketAddr::from(([198, 51, 100, 1], 443));
    for i in 0..200u16 {
        let mut bytes = [0; 64];
        let n = wire::udp::emit_packet(&mut bytes, client, dst, &i.to_be_bytes()).unwrap();
        let bytes = &bytes[..n];
        let (owner, claim) = shared
            .dispatch_owner(
                &realm,
                0,
                PacketView::from_slice(bytes),
                &wire::parse_ip(bytes),
            )
            .unwrap();
        shared
            .handoff_segments(
                owner.worker(),
                realm.scope(),
                &[bytes],
                Instant::now(),
                path(),
                Payload::Endpoint {
                    owner: owner.clone(),
                    check_output: false,
                },
                claim,
            )
            .expect("200 packet UDP burst");
    }
    for i in 0..200u16 {
        let packet = inboxes[1].try_recv().unwrap();
        assert!(packet.ip().ends_with(&i.to_be_bytes()));
    }
    let mut claims = vec![];
    for port in 10000..20000 {
        let packet = syn(SocketAddr::from(([192, 0, 2, 2], port)), dst);
        match shared.dispatch_owner(
            &realm,
            1,
            PacketView::from_slice(&packet),
            &wire::parse_ip(&packet),
        ) {
            Ok((_, claim)) => claims.push(claim.unwrap()),
            Err(error) => {
                assert_eq!(error.kind(), io::ErrorKind::OutOfMemory);
                break;
            }
        }
    }
    let full = serde_json::json!(crate::stats::read::XdpWire(diagnostics, true));
    assert_eq!(full["handoffs"][1][1]["packets"], "200");
    assert_eq!(full["handoffs"][1][1]["refused"], "0");
    assert_eq!(full["dispatch_dropped"], "1");
    assert_eq!(realm.ownership_dir_full(), 1);
}

fn envelope(shared: &Shared, number: u32, scope: ScopeId, at: Instant) -> Envelope {
    let first = number.to_le_bytes();
    let last = [(number as u8).wrapping_add(1); 3];
    let metadata = [(number as u8).wrapping_add(2); 8];
    let mut cell = shared.pool.take().unwrap();
    cell.copy(&[&first, &last], &metadata).unwrap();
    Envelope {
        scope,
        path: path(),
        ingress_at: at,
        cell,
        body: None,
        _claim: None,
        peer: None,
        l3_offset: 0,
        l3_length: 7,
        payload: Payload::Fragment,
    }
}

#[test]
fn whole_scatter_handoff_is_fifo_and_processing_keeps_the_global_cell() {
    let budget = MemoryBudget::new(32 << 20);
    for workers in 2..=4 {
        let (shared, inboxes) = Shared::new(
            workers,
            128,
            usize::from(workers),
            &budget,
            Arc::new(AtomicBool::new(false)),
        )
        .unwrap();
        let mut inboxes = inboxes.into_iter();
        let mut first = inboxes.next().unwrap();
        let mut last = inboxes.next_back().unwrap();
        let dest = usize::from(workers - 1);
        let diagnostics = Diagnostics::new(&budget, workers, 0, std::iter::empty()).unwrap();
        shared.diagnostics.set(Arc::clone(&diagnostics)).unwrap();
        assert_eq!(
            serde_json::json!(crate::stats::read::XdpWire(diagnostics.clone(), false))["cross_worker_handoffs"],
            "0"
        );
        let scope = ScopeId::allocate().unwrap();
        let at = Instant::now();
        for number in 0..512 {
            assert!(
                shared
                    .send(
                        if number < 256 { 0 } else { dest },
                        envelope(&shared, number, scope, at)
                    )
                    .is_ok()
            );
        }
        assert!(
            matches!(shared.handoff_cell(dest, true, || 23), Err(error) if error.kind() == io::ErrorKind::WouldBlock),
            "queued and processing storage share the same 512 cells"
        );
        let processing = first.try_recv().unwrap();
        shared.dequeued(0, &processing, false);
        assert!(
            shared.pool.take().is_none(),
            "dequeue does not refund storage still being processed"
        );
        assert_eq!(processing.ingress_at, at);
        assert_eq!(&processing.cell.bytes.as_ref().unwrap()[..8], &[2; 8]);
        assert_eq!(processing.ip(), &[0, 0, 0, 0, 1, 1, 1]);
        drop(processing);
        let returned = shared.pool.take().unwrap();
        assert!(shared.pool.take().is_none());
        drop(returned);
        let sequence = |packet: &Envelope| u32::from_le_bytes(packet.ip()[..4].try_into().unwrap());
        for number in 1..256 {
            let packet = first.try_recv().unwrap();
            shared.dequeued(0, &packet, false);
            assert_eq!(sequence(&packet), number);
            assert_eq!(packet.path, path());
        }
        for number in 256..512 {
            let packet = last.try_recv().unwrap();
            shared.dequeued(dest, &packet, false);
            assert_eq!(sequence(&packet), number);
        }
        assert_eq!(shared.pool.free.lock().len(), CELLS);
        for number in 0..256 {
            assert!(shared.send(0, envelope(&shared, number, scope, at)).is_ok());
        }
        let refused = shared
            .send(0, envelope(&shared, 256, scope, at))
            .err()
            .unwrap();
        assert_eq!(
            sequence(&refused),
            256,
            "a full destination returns the actual owned envelope"
        );
        drop(refused);
        first.close();
        assert!(shared.send(0, envelope(&shared, 257, scope, at)).is_err());
        while let Ok(packet) = first.try_recv() {
            shared.dequeued(0, &packet, true);
        }
        let full = serde_json::json!(crate::stats::read::XdpWire(diagnostics.clone(), true));
        assert_eq!(full["cross_worker_handoffs"], "768");
        let number = |v: &serde_json::Value| v.as_str().unwrap().parse::<u64>().unwrap();
        let edges = &full["handoff_edges"];
        assert_eq!(edges[dest][1]["no_cell"], "1");
        assert_eq!(
            edges[0][0],
            serde_json::json!({"mailbox_full":"1", "mailbox_closed":"1", "received":"256", "close_drained":"256", "no_cell":"0"})
        );
        for d in 0..usize::from(workers) {
            for k in 0..2 {
                let row = &full["handoffs"][d][k];
                let e = &edges[d][k];
                assert_eq!(
                    number(&row["packets"]),
                    number(&e["received"]) + number(&e["close_drained"])
                );
                assert_eq!(
                    number(&row["refused"]),
                    number(&e["no_cell"])
                        + number(&e["mailbox_full"])
                        + number(&e["mailbox_closed"])
                );
            }
        }
        assert_eq!(
            full["handoffs"][0][0],
            serde_json::json!({"packets":"512", "l3_bytes":"3584", "refused":"2", "refused_l3_bytes":"14"})
        );
        assert_eq!(full["handoffs"][dest][0]["l3_bytes"], "1792");
        assert_eq!(full["handoffs"][dest][1]["refused_l3_bytes"], "23");
        assert_eq!(full["dispatch_dropped"], "0");
    }
}

#[test]
fn bond_peer_moves_future_replies_without_rewriting_retained_output() {
    let peers = PeerAuthority::isolated(Arc::new(true.into()));
    let scope = ScopeId::allocate().unwrap();
    let now = Instant::now();
    let original = peers
        .retain(scope, source(4000, Some(tcp::SYN)), path(), now, false)
        .unwrap();
    let exported = original.clone();
    let mut next = path();
    next.device = 1;
    let current = peers
        .retain(scope, source(4000, Some(tcp::ACK)), next, now, false)
        .unwrap();
    assert_eq!(current.original_path(), next);
    assert_eq!(exported.original_path(), path());
    let mut foreign = next;
    foreign.realm += 1;
    assert!(
        peers
            .retain(scope, source(4000, Some(tcp::ACK)), foreign, now, false)
            .is_none()
    );
    assert_eq!(exported.original_path().device, 0);
    assert_eq!(current.original_path().device, 1);
}

#[test]
fn peer_holds_keep_original_qos_and_prevent_identity_replacement() {
    let peers = PeerAuthority::isolated(Arc::new(true.into()));
    let scope = ScopeId::allocate().unwrap();
    let now = Instant::now();
    let original = peers
        .retain(scope, source(4000, Some(tcp::SYN)), path(), now, false)
        .unwrap();
    let mut replies = None;
    assert_eq!(
        original.cached_reply_path(scope, original.address(), &mut replies),
        Some(path())
    );
    let mut priority = path();
    priority.vlan_tci[0] |= 5 << 13;
    let pending = peers
        .retain(scope, source(4000, Some(tcp::ACK)), priority, now, true)
        .unwrap();
    assert_eq!(pending.path(), Some(path()));
    let fresh = peers
        .retain(scope, source(4000, Some(tcp::ACK)), priority, now, false)
        .unwrap();
    assert_eq!(fresh.path(), Some(priority));
    assert_eq!(
        original.cached_reply_path(scope, original.address(), &mut replies),
        None
    );
    assert_eq!(
        fresh.cached_reply_path(scope, fresh.address(), &mut replies),
        Some(priority)
    );
    assert_eq!(
        fresh.cached_reply_path(ScopeId::HOST, fresh.address(), &mut replies),
        None
    );
    assert_eq!(
        original.path(),
        Some(path()),
        "a later PCP update cannot rewrite an older output snapshot"
    );
    let mut changed = path();
    changed.mac[5] = 4;
    assert!(
        peers
            .retain(
                scope,
                source(4001, Some(tcp::SYN)),
                changed,
                now + PEER_CONFLICT_HOLD,
                false
            )
            .is_none()
    );
    let fragment = peers
        .pin_fragment(scope, source(4000, None).src.ip(), priority)
        .unwrap()
        .unwrap();
    assert_eq!(fragment.path(), Some(priority));
    drop((original, pending, fresh, fragment));
    assert!(
        peers
            .retain(scope, source(4001, Some(tcp::SYN)), changed, now, false)
            .is_none()
    );
    let replacement = peers
        .retain(
            scope,
            source(4001, Some(tcp::SYN)),
            changed,
            now + PEER_CONFLICT_HOLD,
            false,
        )
        .unwrap();
    assert_eq!(replacement.path(), Some(changed));
    let unknown: IpAddr = "192.0.2.55".parse().unwrap();
    let quote = peers
        .pin_fragment(scope, unknown, priority)
        .unwrap()
        .unwrap();
    assert!(!quote.learned());
    assert_eq!(quote.original_path(), priority);
    assert_eq!(
        quote.path(),
        None,
        "an unknown fragment carries metadata without gaining a reply authority"
    );
    let rst = peers
        .retain(
            scope,
            honk_netstack::ValidatedSource {
                src: SocketAddr::new(unknown, 4010),
                ..source(4000, Some(tcp::RST))
            },
            priority,
            now,
            false,
        )
        .unwrap();
    assert!(!rst.learned());
    assert_eq!(peers.slots.lock().len(), 1);
}

#[test]
fn exported_peer_can_finish_during_topology_work_and_holds_its_charge() {
    let budget = MemoryBudget::new(1 << 20);
    let peers = PeerAuthority::test_open(&budget);
    let scope = ScopeId::allocate().unwrap();
    let original = peers
        .retain(
            scope,
            source(4000, Some(tcp::SYN)),
            path(),
            Instant::now(),
            false,
        )
        .unwrap();
    let (sent, received) = sync_channel::channel();
    let observed = std::thread::scope(|threads| {
        let guard = peers.slots.lock();
        threads.spawn(|| {
            let exported = original.clone();
            let snapshot = exported.original_path();
            drop(exported);
            let _ = sent.send(snapshot);
        });
        let observed = received.recv_timeout(Duration::from_secs(3));
        drop(guard);
        observed
    });
    assert_eq!(
        observed.expect("output pin and return must not wait for topology"),
        path()
    );
    drop(peers);
    assert!(
        budget.used() > 0,
        "a retained peer still owns its metadata and counter storage"
    );
    drop(original);
    assert_eq!(budget.used(), 0);
}

#[test]
fn batched_device_pins_flush_on_switch_cross_thread_drop_and_unwind() {
    let gate = Arc::new(AtomicBool::new(true));
    let peers = PeerAuthority::isolated(gate.clone());
    let scope = ScopeId::allocate().unwrap();
    let first = peers
        .retain(
            scope,
            source(40000, Some(tcp::SYN)),
            path(),
            Instant::now(),
            false,
        )
        .unwrap()
        .into_pin();
    let mut other = source(40001, Some(tcp::SYN));
    other.src.set_ip("198.51.100.18".parse().unwrap());
    let second = peers
        .retain(scope, other, path(), Instant::now(), false)
        .unwrap()
        .into_pin();
    let (a, b) = (first.slot, second.slot);
    let independent = first.clone();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut group = BatchUnpin::default();
        group.push(Some(first.clone()));
        group.push(Some(first));
        assert_eq!(peers.pin_count(a), 3);
        group.push(Some(second.clone()));
        assert_eq!(peers.pin_count(a), 1);
        group.push(Some(second));
        panic!("completion callback");
    }));
    assert!(result.is_err());
    assert!(!gate.load(Ordering::Acquire));
    assert_eq!((peers.pin_count(a), peers.pin_count(b)), (1, 0));
    std::thread::spawn(move || drop(independent))
        .join()
        .unwrap();
    assert_eq!(peers.pin_count(a), 0);
    assert!(peers.pin_many(a, 2, true).is_none());
}

#[test]
fn full_peer_table_reuses_only_unpinned_slots_and_never_wraps() {
    let peers = PeerAuthority::isolated(Arc::new(true.into()));
    let scope = ScopeId::allocate().unwrap();
    let now = Instant::now();
    let learn = |n: usize| {
        let mut original = source(41000, Some(tcp::SYN));
        original.src = SocketAddr::from(([198, 18, (n >> 8) as u8, n as u8], 41000));
        peers.retain(scope, original, path(), now, false)
    };
    let mut live: Vec<_> = (0..PEERS).map(|n| learn(n).unwrap()).collect();
    let exported = live[0].clone();
    let (slot, generation) = (exported.pin.slot, exported.generation);
    drop(live.swap_remove(0));
    assert!(learn(PEERS).is_none());
    drop(exported);
    let replacement = learn(PEERS).unwrap();
    assert_eq!(
        (replacement.pin.slot, replacement.generation),
        (slot, generation + 1)
    );
    drop(replacement);
    assert_eq!(peers.pin_count(slot), 0);
    // Exercise the real increment at its unreachable-in-memory arithmetic boundary.
    peers.pins[slot].store(usize::MAX - 3, Ordering::Relaxed);
    assert!(peers.pin_many(slot, 3, true).is_some());
    assert!(peers.pin_many(slot, 1, true).is_none());
    assert_eq!(peers.pin_count(slot), usize::MAX);
    peers.invalidate();
    assert_eq!(peers.revision.load(Ordering::Acquire), u64::MAX);
    peers.pins[slot].store(0, Ordering::Relaxed);
}

#[test]
fn checked_peer_reuses_one_timestamp_until_another_worker_moves_the_path() {
    let peers = PeerAuthority::isolated(Arc::new(true.into()));
    let scope = ScopeId::allocate().unwrap();
    let now = Instant::now();
    let ack = source(4000, Some(tcp::ACK));
    let original = peers
        .retain(scope, source(4000, Some(tcp::SYN)), path(), now, false)
        .unwrap();
    let mut checked = None;
    assert_eq!(
        peers.confirm_tcp::<true>(&original, scope, ack, path(), now, &mut checked),
        Ok(true)
    );

    // A validated steady ACK completes even while another thread owns the authority mutex.
    let (sent, received) = sync_channel::channel();
    std::thread::scope(|threads| {
        let guard = peers.slots.lock();
        threads.spawn(|| {
            sent.send(peers.confirm_tcp::<true>(&original, scope, ack, path(), now, &mut checked))
                .unwrap()
        });
        let result = received.recv_timeout(Duration::from_secs(3));
        drop(guard);
        assert_eq!(result, Ok(Ok(true)));
    });
    let later = now + Duration::from_millis(1);
    let mut moved = path();
    moved.device = 1;
    moved.vlan_tci[0] |= 5 << 13;
    for saturated in [false, true] {
        if saturated {
            peers.saturate_revision_for_test();
        }
        assert_eq!(
            peers.confirm_tcp::<true>(&original, scope, ack, path(), now, &mut checked),
            Ok(true)
        );
        std::thread::scope(|threads| {
            threads
                .spawn(|| drop(peers.retain(scope, ack, moved, later, false).unwrap()))
                .join()
                .unwrap();
        });
        assert_eq!(
            peers.confirm_tcp::<true>(&original, scope, ack, moved, now, &mut checked),
            Ok(false)
        );
        assert_eq!(
            peers.confirm_tcp::<true>(&original, scope, ack, path(), now, &mut checked),
            Err(PeerPathChanged)
        );
        {
            let slots = peers.slots.lock();
            assert_eq!(slots[original.pin.slot].path, moved);
            assert_eq!(slots[original.pin.slot].last_seen, later);
            assert_eq!(peers.pin_count(original.pin.slot), 1);
        }
        assert_eq!(
            peers.confirm_tcp::<false>(&original, scope, ack, path(), now, &mut checked),
            Ok(true)
        );
        assert_eq!(peers.slots.lock()[original.pin.slot].path, path());
    }
    {
        let mut slots = peers.slots.lock();
        slots[original.pin.slot].conflict = Some(later);
        peers.invalidate();
    }
    assert_eq!(
        peers.confirm_tcp::<true>(&original, scope, ack, path(), now, &mut checked),
        Ok(false)
    );
}

fn syn(client: SocketAddr, destination: SocketAddr) -> Vec<u8> {
    tcp_segment(client, destination, 100, 0, tcp::SYN, &[])
}

pub(super) fn tcp_segment(
    client: SocketAddr,
    destination: SocketAddr,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut packet = vec![0; 128 + payload.len()];
    let length = tcp::emit_packet(
        &mut packet,
        client.ip(),
        destination.ip(),
        &tcp::Header {
            src_port: client.port(),
            dst_port: destination.port(),
            seq,
            ack,
            flags,
            window: 60000,
            urgent: 0,
            options: tcp::Options {
                mss: (flags & tcp::SYN != 0).then_some(1460),
                ..Default::default()
            },
        },
        [payload, &[]],
    )
    .unwrap();
    packet.truncate(length);
    packet
}

fn ipv4_halves(packet: &[u8]) -> [Vec<u8>; 2] {
    std::array::from_fn(|part| {
        let (offset, end, flags) = if part == 0 {
            (0, 16, 0x2000u16)
        } else {
            (16, packet.len() - 20, 2)
        };
        let mut fragment = packet[..20].to_vec();
        fragment.extend_from_slice(&packet[20 + offset..20 + end]);
        let len = fragment.len() as u16;
        fragment[2..4].copy_from_slice(&len.to_be_bytes());
        fragment[6..8].copy_from_slice(&flags.to_be_bytes());
        fragment[10..12].fill(0);
        let sum = wire::checksum::checksum(&fragment[..20]);
        fragment[10..12].copy_from_slice(&sum.to_be_bytes());
        fragment
    })
}

fn install_placement(
    shared: &Shared,
    realm: &PacketRealm,
    mtu: u32,
    budget: &Arc<MemoryBudget>,
) -> io::Result<()> {
    let mut placements = Placements::new(1, budget)?;
    let path = path();
    placements.entries.push(Placement {
        realm: realm.clone(),
        realm_id: path.realm,
        device: path.device,
        link: LogicalLink {
            mtu,
            mac: [4; 6],
            path: LinkPath {
                physical_ifindex: 2,
                vlan_tci: path.vlan_tci,
                vlan_proto: path.vlan_proto,
                vlan_count: path.vlan_count,
            },
        },
    });
    assert!(shared.placements.set(Arc::new(placements)).is_ok());
    Ok(())
}

async fn join_drivers(
    endpoints: &PacketEndpoints,
    supervisor: &mut PacketEndpointOwner,
    drivers: &mut [PacketDriver],
) {
    endpoints.close();
    let (_, joined) = poll_fn(|cx| {
        for driver in drivers.iter_mut() {
            driver.service(cx, Instant::now());
        }
        supervisor.poll_join_plane(cx)
    })
    .await
    .unwrap();
    joined.unwrap();
}

#[tokio::test]
async fn physical_tcp_placement_follows_rx_and_recovers_migrated_scatter_quotes_and_fragments() {
    use futures::FutureExt as _;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for (w, queues, syn_queue, owner) in [
        (2u8, &[2][..], 1, 1),
        (2, &[2, 2], 1, 1),
        (3, &[6], 5, 2),
        (4, &[4], 2, 2),
        (4, &[4, 1], 3, 0),
        (4, &[4, 2], 3, 1),
        (4, &[4, 4], 3, 3),
    ] {
        let workers = usize::from(w);
        let members = queues.len();
        let last_rx = workers - 1;
        let incoming = queue_owner(syn_queue, workers);
        let migrated = if owner == 0 { last_rx } else { 0 };
        let budget = MemoryBudget::new(CAPTURE_MEMORY);
        let mtu = if members > 1 { 9000 } else { 1500 };
        let (shared, mut inboxes) = Shared::new(
            w,
            mtu + 100,
            queues.iter().sum(),
            &budget,
            Arc::new(AtomicBool::new(true)),
        )
        .unwrap();
        let count = realm_worker_count(workers, queues.iter().copied());
        let (realm, owners) = capture_realm_for_workers(
            mtu as u32,
            1,
            16,
            count,
            members,
            queues == [workers],
            crate::xdp::InterfaceRole::Lan,
            honk_netstack::TxCaps::NONE,
            honk_netstack::CongestionControl::Cubic,
            &budget,
        )
        .unwrap();
        let plane = crate::control::tests::support::control_plane(Config::default());
        let slots = crate::control::tests::support::tcp_slots(&plane);
        let (endpoints, mut supervisor, mut drivers) = PacketEndpoints::start_driven(
            plane,
            vec![(realm.clone(), owners)],
            4,
            None,
            ScopeId::HOST,
        )
        .await
        .unwrap();
        poll_fn(|cx| supervisor.poll_ready(cx)).await.unwrap();
        let _held = slots
            .clone()
            .try_acquire_many_owned(slots.available_permits() as u32)
            .unwrap();
        let at = Instant::now();
        let scope = realm.scope();
        let path = path();
        install_placement(&shared, &realm, mtu as u32, &budget).unwrap();
        let destination = SocketAddr::from(([198, 51, 100, 1], 443));
        let mut clients = (41000..60000)
            .map(|port| SocketAddr::from(([192, 0, 2, 1], port)))
            .filter(|client| realm.worker_for_tcp(*client, destination) == 0);
        let client = clients.next().unwrap();
        let input_on = |local, segments: &[&[u8]], path| {
            shared
                .physical_endpoint(
                    &mut None,
                    &endpoints,
                    &realm,
                    local,
                    &IngressL3::new(segments).unwrap(),
                    &mut [0; 9000],
                    (at, at),
                    path,
                    None,
                    &mut None,
                    &mut Default::default(),
                )
                .unwrap()
        };
        let input = |local, segments: &[&[u8]]| input_on(local, segments, path);
        let deliver = |inboxes: &mut [mpsc::Receiver<Envelope>], worker: usize, original: &[u8]| {
            let queued = inboxes[worker].try_recv().unwrap();
            if queued.body.is_some() {
                let ip = wire::parse_ip(queued.ip()).unwrap();
                let expected = wire::parse_ip(original).unwrap();
                assert_eq!(
                    (ip.src, ip.dst, ip.proto),
                    (expected.src, expected.dst, expected.proto)
                );
                assert_eq!(&queued.ip()[ip.payload], &original[expected.payload]);
            } else {
                assert_eq!(queued.ip(), original);
            }
            assert!(
                matches!(&queued.payload, Payload::Endpoint { owner, .. } if owner.worker() == worker)
            );
            queued
                .receive_endpoint(
                    &shared,
                    &endpoints,
                    &PhysicalPacket::parse(queued.ip()),
                    at,
                    None,
                    &mut None,
                )
                .unwrap();
        };
        let first = syn(client, destination);
        input(incoming, &[&first[..21], &first[21..]]);
        if incoming != owner {
            deliver(&mut inboxes, owner, &first);
        }
        assert!(inboxes.iter_mut().all(|inbox| inbox.try_recv().is_err()));
        let actual = &realm.owners()[owner];
        let others = || {
            realm
                .owners()
                .iter()
                .filter(|scope| scope.worker() != owner)
        };
        assert!(endpoints.retains_with_lineage(scope, client, destination, wire::PROTO_TCP, None));
        assert!(!endpoints.retains_with_lineage(
            scope,
            client,
            destination,
            wire::PROTO_TCP,
            std::num::NonZeroU64::new(1)
        ));
        assert!(others().all(|other| other.poll_accept().is_none()));
        let (_, mut flow) = actual.poll_accept().unwrap();
        actual.drive(at);
        let reply = actual.next_output().await.unwrap();
        let ip = wire::parse_ip(reply.packet()).unwrap();
        let (header, _) = tcp::parse(&reply.packet()[ip.payload]).unwrap();
        assert_eq!(header.flags, tcp::SYN | tcp::ACK);
        let server = header.seq.wrapping_add(1);
        let mut ptb = [0; 256];
        let n = wire::icmp::emit_packet_too_big(
            &mut ptb,
            "198.51.100.2".parse().unwrap(),
            destination.ip(),
            1280,
            reply.packet(),
        )
        .unwrap();
        let quoted = [&ptb[..21], &ptb[21..n]];
        input(migrated, &quoted);
        deliver(&mut inboxes, owner, &ptb[..n]);
        let ack = tcp_segment(client, destination, 101, server, tcp::ACK, &[]);
        input(migrated, &[&ack]);
        deliver(&mut inboxes, owner, &ack);
        let data = tcp_segment(client, destination, 101, server, tcp::ACK, b"physical data");
        let [head, tail] = ipv4_halves(&data);
        input(last_rx, &[&head]);
        let head = inboxes[0].try_recv().unwrap();
        shared.dispatch_envelope(&endpoints, head, None).unwrap();
        if w == 4 {
            input(last_rx, &[&tail]);
            let tail = inboxes[0].try_recv().unwrap();
            shared.dispatch_envelope(&endpoints, tail, None).unwrap();
        } else {
            input(0, &[&tail]);
        }
        if owner != 0 {
            deliver(&mut inboxes, owner, &data);
        }
        let mut bytes = [0; 13];
        flow.read_exact(&mut bytes).now_or_never().unwrap().unwrap();
        assert_eq!(&bytes, b"physical data");
        for other in others() {
            other.drive(at);
            assert!(
                other
                    .poll_output(&mut Context::from_waker(std::task::Waker::noop()))
                    .is_pending()
            );
        }

        if members > 1 {
            flow.write_all(b"pending").now_or_never().unwrap().unwrap();
            let payload = vec![0x35; 8960];
            let jumbo = tcp_segment(client, destination, 114, server, tcp::ACK, &payload);
            assert_eq!(jumbo.len(), 9000);
            let moved = ReturnPath { device: 1, ..path };
            input_on(
                owner,
                &[&jumbo[..4000], &jumbo[4000..8000], &jumbo[8000..]],
                moved,
            );
            let mut received = vec![0; payload.len()];
            flow.read_exact(&mut received)
                .now_or_never()
                .unwrap()
                .unwrap();
            assert_eq!(received, payload);
            assert!(inboxes.iter_mut().all(|inbox| inbox.try_recv().is_err()));
            actual.drive(at);
            let mut sent = false;
            while let Poll::Ready(Some(output)) =
                actual.poll_output(&mut Context::from_waker(std::task::Waker::noop()))
            {
                if output.packet().ends_with(b"pending") {
                    assert_eq!(output.flow_id(), Some(flow.flow_id()));
                    assert_eq!(output.peer_hold().unwrap().original_path(), path);
                    sent = true;
                }
                output.release();
            }
            assert!(sent, "pending reply must use its original bond member");
        }
        assert_eq!(reply.peer_hold().unwrap().original_path(), path);
        reply.release();

        let next_client = clients.next().unwrap();
        let next = syn(next_client, destination);
        input(incoming, &[&next]);
        if incoming != owner {
            deliver(&mut inboxes, owner, &next);
        }
        input(migrated, &[&next]);
        deliver(&mut inboxes, owner, &next);
        assert!(actual.poll_accept().is_some());
        assert!(actual.poll_accept().is_none());
        assert!(others().all(|other| other.poll_accept().is_none()));
        if members == 1 {
            let fresh = (41000..60000)
                .map(|port| SocketAddr::from(([192, 0, 2, 1], port)))
                .find(|client| realm.worker_for_tcp(*client, destination) == 1)
                .unwrap();
            let [head, tail] = ipv4_halves(&syn(fresh, destination));
            input(last_rx, &[&head]);
            let head = inboxes[0].try_recv().unwrap();
            shared.dispatch_envelope(&endpoints, head, None).unwrap();
            input(0, &[&tail]);
            assert_eq!(realm.owners()[0].poll_accept().unwrap().0.client, fresh);
            assert!(inboxes.iter_mut().all(|inbox| inbox.try_recv().is_err()));
        }
        drop(flow);
        join_drivers(&endpoints, &mut supervisor, &mut drivers).await;
    }
}

#[test]
fn two_runtime_stack_owners_join_only_after_their_exact_output_returns() {
    let budget = MemoryBudget::new(CAPTURE_MEMORY);
    let (realm, owners) = capture_realm(1500, 1, 256, 2, 1, &budget).unwrap();
    let destination = SocketAddr::from(([198, 51, 100, 1], 443));
    let rendezvous = Arc::new(Barrier::new(3));
    let (send, receive) = sync_channel::channel();
    let mut joins = Vec::new();
    let mut completions = Vec::new();
    for (worker, owner) in owners.into_iter().enumerate() {
        let scope = realm.owner(worker).unwrap().clone();
        let client = (4000..60000)
            .map(|port| SocketAddr::from(([192, 0, 2, 1], port)))
            .find(|client| realm.worker_for_tcp(*client, destination) == worker)
            .unwrap();
        let rendezvous = Arc::clone(&rendezvous);
        let send = send.clone();
        let (closed, completion) = sync_channel::channel();
        completions.push(completion);
        joins.push(std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let owner = tokio::spawn(owner.run());
                rendezvous.wait();
                let (rx, _) = scope.receive_with_source(
                    &syn(client, destination),
                    Instant::now(),
                    false,
                    |_, _| true,
                );
                assert_eq!(rx, honk_netstack::Rx::Consumed);
                let (_, flow) = scope.poll_accept().unwrap();
                let output = scope.next_output().await.unwrap();
                let ip = wire::parse_ip(output.packet()).unwrap();
                let (header, _) = tcp::parse(&output.packet()[ip.payload]).unwrap();
                assert_eq!(header.flags & (tcp::SYN | tcp::ACK), tcp::SYN | tcp::ACK);
                assert_eq!(header.dst_port, client.port());
                drop(flow);
                scope.shutdown(true);
                assert!(
                    send.send((worker, std::thread::current().id(), output))
                        .is_ok()
                );
                owner.await.unwrap();
                closed.send(()).unwrap();
            });
        }));
    }
    rendezvous.wait();
    let mut outputs: [Option<OutputLease>; 2] = [None, None];
    let mut tids = [None, None];
    for _ in 0..2 {
        let (worker, tid, output) = receive.recv_timeout(Duration::from_secs(5)).unwrap();
        outputs[worker] = Some(output);
        tids[worker] = Some(tid);
    }
    assert_ne!(tids[0], tids[1]);
    assert_eq!(
        outputs[0].as_ref().unwrap().scope(),
        outputs[1].as_ref().unwrap().scope()
    );
    assert_eq!(
        outputs[0].as_ref().unwrap().flow_id(),
        outputs[1].as_ref().unwrap().flow_id()
    );
    assert!(completions.iter().all(|completion| matches!(
        completion.try_recv(),
        Err(sync_channel::TryRecvError::Empty)
    )));
    outputs[0].take().unwrap().release();
    completions[0].recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(
        matches!(
            completions[1].try_recv(),
            Err(sync_channel::TryRecvError::Empty)
        ),
        "same logical scope and FlowId cannot release the other Stack"
    );
    outputs[1].take().unwrap().release();
    completions[1].recv_timeout(Duration::from_secs(5)).unwrap();
    for join in joins {
        join.join().unwrap();
    }
}

#[test]
fn calibration_requires_both_actual_owner_contexts_and_changes_with_either() {
    let budget = MemoryBudget::new(32 << 20);
    let (shared, _) = Shared::new(2, 128, 2, &budget, Arc::new(AtomicBool::new(false))).unwrap();
    shared.polling_context(0, Ok("queue0-cpu0".into()));
    assert!(shared.combined_polling_context().is_err());
    shared.polling_context(1, Ok("queue1-cpu1".into()));
    let both = shared.combined_polling_context().unwrap();
    assert_ne!(
        both, "queue0-cpu0",
        "single-owner evidence cannot authorize two-owner polling"
    );
    shared.polling_context(1, Ok("queue1-cpu2".into()));
    assert_ne!(both, shared.combined_polling_context().unwrap());
    shared.polling_context(1, Err("offload_query_failed"));
    assert_eq!(
        shared.combined_polling_context(),
        Err("offload_query_failed")
    );
}

#[test]
fn peer_unwind_closes_common_admission_before_refunding_identity() {
    let admission = Arc::new(AtomicBool::new(true));
    let peers = PeerAuthority::isolated(Arc::clone(&admission));
    let scope = ScopeId::allocate().unwrap();
    let hold = peers
        .retain(
            scope,
            source(4000, Some(tcp::SYN)),
            path(),
            Instant::now(),
            false,
        )
        .unwrap();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _hold = hold;
        panic!("injected protocol owner unwind");
    }));
    assert!(result.is_err());
    assert!(!admission.load(Ordering::SeqCst));
    assert_eq!(peers.pin_count(0), 0);
}

#[tokio::test]
async fn quiescence_waits_for_worker_to_seal_its_mailbox() {
    quiesce_mailbox(true).await;
}

#[tokio::test]
async fn idle_secondary_rearms_quiesce_after_begin_close_during_wake_drain() {
    quiesce_mailbox(false).await;
}

async fn quiesce_mailbox(close_before_start: bool) {
    let budget = MemoryBudget::new(CAPTURE_MEMORY);
    let admission = Arc::new(AtomicBool::new(true));
    let (shared, mut inboxes) = Shared::new(2, 128, 2, &budget, Arc::clone(&admission)).unwrap();
    let receiver = inboxes.pop().unwrap();
    let permit = shared.slots[1].sender.clone().try_reserve_owned().unwrap();
    let diagnostics = Diagnostics::new(&budget, 2, 0, std::iter::empty()).unwrap();
    shared.diagnostics.set(diagnostics.clone()).unwrap();
    assert!(
        shared
            .placements
            .set(Arc::new(Placements::new(0, &budget).unwrap()))
            .is_ok()
    );
    let (realm, mut owners) = capture_realm(1500, 1, 16, 1, 1, &budget).unwrap();
    let scope = realm.owner(0).unwrap().clone();
    let config = Config::default();
    let polling = AdaptivePoll::new(polling::PollingPublication::new(&config), None);
    let plane = crate::control::tests::support::control_plane(config);
    let shutdown = plane.shutdown_intent();
    let (endpoints, supervisor) =
        PacketEndpoints::new(plane, vec![(scope.clone(), owners.pop().unwrap())], 4)
            .await
            .unwrap();

    if close_before_start {
        shared.begin_close();
    }
    let quiescing = poll_fn(|cx| shared.poll_quiesced(cx, 1..2));
    tokio::pin!(quiescing);
    assert!(futures::poll!(quiescing.as_mut()).is_pending());

    let (grant, startup) = oneshot::channel();
    assert!(
        grant
            .send(StartupGrant {
                realms: vec![],
                window: None
            })
            .is_ok()
    );
    let mut worker = Worker::start(
        1,
        Arc::clone(&shared),
        &mut Vec::new(),
        endpoints.clone(),
        receiver,
        startup,
        polling,
        budget,
        tokio::runtime::Handle::current().metrics().num_workers(),
        false,
        shutdown,
    )
    .unwrap();
    if !close_before_start {
        let control = worker.test_control();
        tokio::time::timeout(Duration::from_secs(5), async {
            while control.pending_wait().is_none() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        // Force begin_close into the first pass after idle, before it drains old wakes.
        shared.slots[1]
            .close_before_drain
            .store(true, Ordering::Release);
        shared.wake_worker(1);
    }
    tokio::time::timeout(Duration::from_secs(5), shared.slots[1].sender.closed())
        .await
        .unwrap();
    // Once the receiver closes, this pass has already sampled an unarmed drain.
    assert!(!admission.load(Ordering::Acquire));
    assert!(futures::poll!(quiescing.as_mut()).is_pending());
    shared.quiesce(1..2, Instant::now() + Duration::from_secs(5));
    tokio::time::timeout(Duration::from_secs(5), quiescing)
        .await
        .unwrap()
        .unwrap();

    let rejected = shared.send(1, envelope(&shared, 7, scope.scope(), Instant::now()));
    assert!(rejected.is_err());
    drop(rejected);
    assert!(!shared.lifecycle.lock().owners[1].exited);
    endpoints.close();
    supervisor.run().await.unwrap();
    let mut joining = std::pin::pin!(worker.join());
    assert!(
        futures::poll!(joining.as_mut()).is_pending(),
        "a producer's reserved mailbox slot keeps the closed receiver nonterminal"
    );
    let late = envelope(&shared, 8, scope.scope(), Instant::now());
    drop(permit.send(late));
    tokio::time::timeout(Duration::from_secs(5), joining)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(shared.pool.free.lock().len(), CELLS);
    // The fixture's reserved slot bypasses Shared::send; only actual drain is counted.
    let wire = serde_json::json!(crate::stats::read::XdpWire(diagnostics, false));
    assert_eq!(wire["handoff_edges"][1][0]["close_drained"], "1");
    assert_eq!(wire["handoff_edges"][1][0]["mailbox_closed"], "1");
}

#[test]
fn emergency_close_revokes_worker_drain_permission() {
    let budget = MemoryBudget::new(32 << 20);
    let (shared, _) = Shared::new(2, 128, 2, &budget, Arc::new(AtomicBool::new(true))).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    shared.quiesce(1..2, deadline);
    let mut kicks = 0;
    shared.slots[1]
        .kick_gate
        .with_kick(false, || {
            kicks += 1;
            Ok(())
        })
        .unwrap();
    assert_eq!(kicks, 1);

    shared.close();
    shared.quiesce(1..2, deadline);
    shared.slots[1]
        .kick_gate
        .with_kick(false, || panic!("revoked kick"))
        .unwrap();
    shared.acknowledge_quiescence(1);
    let mut cx = Context::from_waker(std::task::Waker::noop());
    assert!(shared.poll_quiesced(&mut cx, 1..2).is_pending());
}

#[test]
fn elapsed_quiesce_deadline_prevents_a_late_acknowledgement() {
    let budget = MemoryBudget::new(32 << 20);
    let (shared, _) = Shared::new(2, 128, 2, &budget, Arc::new(AtomicBool::new(true))).unwrap();
    shared.quiesce(1..2, Instant::now());
    shared.slots[1]
        .kick_gate
        .with_kick(false, || panic!("expired kick"))
        .unwrap();
    shared.acknowledge_quiescence(1);
    let mut cx = Context::from_waker(std::task::Waker::noop());
    assert!(shared.poll_quiesced(&mut cx, 1..2).is_pending());
}

#[tokio::test]
async fn failed_retained_worker_reports_before_joining_its_live_thread() {
    let budget = MemoryBudget::new(32 << 20);
    let (shared, _) = Shared::new(2, 128, 2, &budget, Arc::new(AtomicBool::new(true))).unwrap();
    let (fail, failed) = sync_channel::channel();
    let (release, retained) = sync_channel::channel();
    let (finished, terminal) = tokio::sync::oneshot::channel();
    let thread_shared = Arc::clone(&shared);
    let thread = std::thread::spawn(move || {
        failed.recv().unwrap();
        thread_shared.failed(1, anyhow::anyhow!("injected retained worker failure"));
        let _ = retained.recv();
        thread_shared.lifecycle.lock().owners[1].exited = true;
        thread_shared.wake_coordinator();
        let _ = finished.send(());
        Vec::new()
    });
    let mut worker = Worker {
        owner_id: 1,
        shared: Arc::clone(&shared),
        thread: Some(thread),
    };
    shared.quiesce(1..2, Instant::now() + Duration::from_secs(5));
    let quiescing = poll_fn(|cx| shared.poll_quiesced(cx, 1..2));
    tokio::pin!(quiescing);
    assert!(futures::poll!(quiescing.as_mut()).is_pending());
    let result = {
        let joining = worker.join();
        tokio::pin!(joining);
        poll_fn(|cx| match joining.as_mut().poll(cx) {
            Poll::Pending => Poll::Ready(()),
            Poll::Ready(_) => panic!("nonterminal worker reported joined"),
        })
        .await;
        fail.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            (quiescing.as_mut().await, joining.as_mut().await)
        })
        .await
    };
    let retained_thread = worker
        .thread
        .as_ref()
        .is_some_and(|thread| !thread.is_finished());
    let still_nonterminal = !shared.lifecycle.lock().owners[1].exited;
    release.send(()).unwrap();
    terminal.await.unwrap();
    if let Some(thread) = worker.thread.take() {
        tokio::task::spawn_blocking(move || thread.join())
            .await
            .unwrap()
            .unwrap();
    }
    let (quiesced, joined) = result.expect("failure must wake both waits before thread exit");
    for result in [quiesced, joined.map(drop)] {
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("injected retained worker failure")
        );
    }
    assert!(
        retained_thread && still_nonterminal,
        "failure keeps the actual live thread in its owner"
    );
    assert!(!shared.admission.load(Ordering::Acquire));
}

#[tokio::test]
async fn worker_one_panic_rejects_readiness_and_join_while_retained() {
    // A real retained worker outlives this test, so give it its own process.
    if crate::test_support::run_exact_in_child(
        "HONK_XDP_WORKER_PANIC_CHILD",
        "xdp::worker::tests::worker_one_panic_rejects_readiness_and_join_while_retained",
    ) {
        return;
    }

    const WAIT: Duration = Duration::from_secs(5);
    let budget = MemoryBudget::new(CAPTURE_MEMORY);
    let admission = Arc::new(AtomicBool::new(false));
    let (shared, mut inboxes) = Shared::new(2, 128, 2, &budget, Arc::clone(&admission)).unwrap();
    let receiver = inboxes.pop().unwrap();
    assert!(
        shared
            .placements
            .set(Arc::new(Placements::new(0, &budget).unwrap()))
            .is_ok()
    );
    let (realm, mut owners) = capture_realm(1500, 1, 16, 1, 1, &budget).unwrap();
    let scope = realm.owner(0).unwrap().clone();
    let config = Config::default();
    let polling = AdaptivePoll::new(polling::PollingPublication::new(&config), None);
    let plane = crate::control::tests::support::control_plane(config);
    let shutdown = plane.shutdown_intent();
    let (endpoints, supervisor) = tokio::time::timeout(
        WAIT,
        PacketEndpoints::new(plane, vec![(scope.clone(), owners.pop().unwrap())], 1),
    )
    .await
    .unwrap()
    .unwrap();

    shared.ready(0);
    assert!(
        shared
            .all_ready(&mut Context::from_waker(std::task::Waker::noop()))
            .is_pending()
    );
    let (grant, startup) = oneshot::channel();
    assert!(
        grant
            .send(StartupGrant {
                realms: vec![],
                window: None
            })
            .is_ok()
    );
    let mut worker = Worker::start(
        1,
        Arc::clone(&shared),
        &mut Vec::new(),
        endpoints.clone(),
        receiver,
        startup,
        polling,
        budget,
        tokio::runtime::Handle::current().metrics().num_workers(),
        false,
        shutdown,
    )
    .unwrap();
    tokio::time::timeout(WAIT, poll_fn(|cx| shared.all_ready(cx)))
        .await
        .unwrap()
        .unwrap();

    // Fault the internal envelope extent after the real worker has published readiness.
    let mut fault = envelope(&shared, 1, scope.scope(), Instant::now());
    fault.payload = Payload::Endpoint {
        owner: scope,
        check_output: false,
    };
    fault.l3_length += 1;
    admission.store(true, Ordering::Release);
    assert!(shared.send(1, fault).is_ok());
    let failure = tokio::time::timeout(WAIT, poll_fn(|cx| shared.poll_quiesced(cx, 1..2)))
        .await
        .expect("the actual worker panic must wake the coordinator")
        .unwrap_err();
    assert!(failure.to_string().contains("XDP worker 1 panicked"));
    tokio::time::timeout(WAIT, async {
        while admission.load(Ordering::Acquire) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("worker panic must close capture admission");
    assert!(matches!(
        shared.all_ready(&mut Context::from_waker(std::task::Waker::noop())),
        Poll::Ready(Err(_))
    ));
    let joined = tokio::time::timeout(WAIT, worker.join())
        .await
        .expect("join must report failure without waiting for the retained thread")
        .err()
        .unwrap();
    assert_eq!(joined.to_string(), failure.to_string());
    assert!(!shared.lifecycle.lock().owners[1].exited);
    assert!(
        worker
            .thread
            .as_ref()
            .is_some_and(|thread| !thread.is_finished())
    );

    endpoints.close();
    tokio::time::timeout(WAIT, supervisor.run())
        .await
        .unwrap()
        .unwrap();
    assert!(
        !shared.slots[1].sender.is_closed(),
        "the retained worker still owns its mailbox"
    );
}

#[tokio::test]
async fn single_and_scatter_ingress_preserve_owner_fragment_peer_and_protocol_counts() {
    let budget = MemoryBudget::new(CAPTURE_MEMORY);
    let (shared, mut inboxes) = Shared::new(2, 2048, 2, &budget, Arc::new(true.into())).unwrap();
    let (realm, owners) = capture_realm(1500, 1, 16, 2, 1, &budget).unwrap();
    let plane = crate::control::tests::support::control_plane(Config::default());
    let (endpoints, mut supervisor, mut drivers) =
        PacketEndpoints::start_driven(plane, vec![(realm.clone(), owners)], 2, None, ScopeId::HOST)
            .await
            .unwrap();
    for driver in &mut drivers {
        driver.make_local(2).unwrap();
    }
    poll_fn(|cx| {
        for driver in &mut drivers {
            driver.service(cx, Instant::now());
        }
        supervisor.poll_ready(cx)
    })
    .await
    .unwrap();

    let client = (41000..60000)
        .map(|port| SocketAddr::new("2001:db8::1".parse().unwrap(), port))
        .find(|&src| realm.worker_for_udp(src) == 1)
        .unwrap();
    let mut udp = vec![0; 96];
    let n = wire::udp::emit_packet(
        &mut udp,
        client,
        "[2001:db8::2]:443".parse().unwrap(),
        &[7; 16],
    )
    .unwrap();
    udp.truncate(n);
    udp[6] = 60;
    udp.splice(40..40, [wire::PROTO_UDP, 0, 0, 0, 0, 0, 0, 0]);
    udp[4..6].copy_from_slice(&32u16.to_be_bytes());
    let mut fragment6 = udp.clone();
    fragment6[6] = 44;
    fragment6[43] = 1;
    let [fragment4, _, _] = crate::xdp::routing_input::test_fragments();
    let mut bad = fragment4.clone();
    bad[10] ^= 1;
    let now = Instant::now();
    let mut edges = IngressEdges::default();
    for (bytes, target, fragment) in [
        (&udp[..], 1, false),
        (&fragment4, 0, true),
        (&fragment6, 0, true),
        (&bad, 0, false),
        (&udp[..39], 0, false),
    ] {
        let local = 1 - target;
        for segments in [&[bytes][..], &[&bytes[..13], &bytes[13..]][..]] {
            let l3 = IngressL3::new(segments).unwrap();
            let (reference, _) = realm.dispatch_owner(local, l3.view).unwrap();
            assert_eq!(reference.worker(), target);
            let received = shared
                .physical_endpoint(
                    &mut None,
                    &endpoints,
                    &realm,
                    local,
                    &l3,
                    &mut [],
                    (now, now),
                    path(),
                    Some(&mut drivers[local]),
                    &mut None,
                    &mut edges,
                )
                .unwrap();
            assert_eq!(received, PacketReceive::default());
            let queued = inboxes[target].try_recv().unwrap();
            shared.dequeued(target, &queued, false);
            assert_eq!(queued.ip(), bytes);
            if fragment {
                assert!(matches!(queued.payload, Payload::Fragment));
                let peer = queued.peer.as_ref().unwrap();
                assert_eq!(peer.address(), wire::packet_addresses(bytes).unwrap().0);
                assert!(!peer.learned());
                assert_eq!(peer.original_path(), path());
            } else {
                assert!(
                    matches!(&queued.payload, Payload::Endpoint { owner, check_output: false } if owner.same_owner(reference))
                );
                assert!(queued.peer.is_none());
            }
        }
    }
    for counts in [edges.handoff_attempted, edges.handoff_accepted] {
        assert_eq!(
            (counts.udp, counts.fragment, counts.other, counts.tcp),
            (2, 4, 4, 0)
        );
    }
    assert_eq!(edges.invalid_l3, 0);
    assert_eq!(shared.peer_count(), 0);
    join_drivers(&endpoints, &mut supervisor, &mut drivers).await;
}

#[tokio::test]
async fn udp_ingress_separates_local_attempts_from_unprocessed_remote_envelopes() {
    let budget = MemoryBudget::new(CAPTURE_MEMORY);
    let (shared, mut inboxes) = Shared::new(2, 128, 2, &budget, Arc::new(true.into())).unwrap();
    let (realm, endpoints, supervisor) = singleton_udp(&budget, 1).await;
    let mut bytes = [0; 64];
    let src = source(41000, None);
    let n = wire::udp::emit_packet(&mut bytes, src.src, src.dst, b"test").unwrap();
    bytes[n - 1] ^= 1; // IP protocol is visible, but the UDP checksum cannot qualify.
    let packet = &bytes[..n];
    let mut edges = IngressEdges::default();
    let now = Instant::now();
    for local in [0, 1] {
        let report = shared
            .physical_endpoint(
                &mut None,
                &endpoints,
                &realm,
                local,
                &IngressL3::new(&[packet]).unwrap(),
                &mut [],
                (now, now),
                path(),
                None,
                &mut None,
                &mut edges,
            )
            .unwrap();
        assert!(!report.qualified_rx);
    }
    assert_eq!(edges.local_endpoint.udp, 1);
    assert_eq!(edges.handoff_attempted.udp, 1);
    assert_eq!(edges.handoff_accepted.udp, 1);
    assert_eq!(edges.mailbox_received.udp, 0);
    assert_eq!(edges.local_endpoint.tcp, 0);
    assert_eq!(edges.handoff_attempted.fragment, 0);
    assert_eq!(inboxes[0].try_recv().unwrap().ip(), packet);
    endpoints.close();
    supervisor.run().await.unwrap();
}

#[tokio::test]
async fn worker_zero_mailbox_reassembles_then_delivers() -> anyhow::Result<()> {
    use futures::FutureExt as _;
    use tokio::io::AsyncReadExt as _;
    let budget = MemoryBudget::new(CAPTURE_MEMORY);
    let admission = Arc::new(true.into());
    let (shared, mut inboxes) = Shared::new(2, 2048, 2, &budget, admission)?;
    let diag = Diagnostics::new(&budget, 2, 0, std::iter::empty())?;
    shared.diagnostics.set(diag.clone()).unwrap();
    let (realm, owners) = capture_realm(1500, 1, 16, 1, 1, &budget)?;
    install_placement(&shared, &realm, 1500, &budget)?;
    let path = path();
    let config = Config::default();
    let polling = AdaptivePoll::new(polling::PollingPublication::new(&config), None);
    let plane = crate::control::tests::support::control_plane(config);
    let shutdown = plane.shutdown_intent();
    let slots = crate::control::tests::support::tcp_slots(&plane);
    let _held = slots
        .clone()
        .try_acquire_many_owned(slots.available_permits() as u32)?;
    let (endpoints, mut owner, mut drivers) =
        PacketEndpoints::start_driven(plane, vec![(realm.clone(), owners)], 1, None, ScopeId::HOST)
            .await?;
    poll_fn(|cx| owner.poll_ready(cx)).await?;
    let actual = &realm.owners()[0];
    let client = SocketAddr::from(([192, 0, 2, 1], 41237));
    let dst = SocketAddr::from(([198, 51, 100, 1], 443));
    let now = Instant::now();
    let receive = |bytes: &[u8]| {
        let packet = PhysicalPacket::parse(bytes);
        shared.receive_with_output_check(
            &endpoints, actual, &packet, now, now, path, false, None, &mut None,
        )
    };
    receive(&syn(client, dst))?;
    let (_, mut flow) = actual.poll_accept().expect("single original TCP accept");
    actual.drive(now);
    let synack = actual.next_output().await.unwrap();
    let ip = wire::parse_ip(synack.packet()).unwrap();
    let (header, _) = tcp::parse(&synack.packet()[ip.payload]).unwrap();
    let ack = header.seq.wrapping_add(1);
    synack.release();
    receive(&tcp_segment(client, dst, 101, ack, tcp::ACK, &[]))?;
    let (grant, startup) = oneshot::channel();
    let mut worker = Worker::start(
        0,
        shared.clone(),
        &mut vec![],
        endpoints.clone(),
        inboxes.remove(0),
        startup,
        polling,
        budget,
        tokio::runtime::Handle::current().metrics().num_workers(),
        false,
        shutdown,
    )?;
    assert!(
        grant
            .send(StartupGrant {
                realms: vec![],
                window: None
            })
            .is_ok()
    );
    let mut edges = IngressEdges::default();
    for fragment in ipv4_halves(&tcp_segment(
        client,
        dst,
        101,
        ack,
        tcp::ACK,
        b"one delivery",
    )) {
        shared.physical_endpoint(
            &mut None,
            &endpoints,
            &realm,
            1,
            &IngressL3::new(&[&fragment]).unwrap(),
            &mut [0; 2048],
            (now, now),
            path,
            None,
            &mut None,
            &mut edges,
        )?;
    }
    let mut bytes = [0; 12];
    let result=tokio::time::timeout(Duration::from_secs(4), async {tokio::select!{biased; error=poll_fn(|cx|shared.poll_worker_failure(cx)) => Err(error), read=flow.read_exact(&mut bytes)=>read.map(|_|()).map_err(Into::into)}}).await?;
    assert!(
        result.is_ok(),
        "worker zero rejected its fragment mailbox: {result:?}"
    );
    assert_eq!(&bytes, b"one delivery");
    assert!(flow.read(&mut bytes).now_or_never().is_none());
    drop(flow);
    shared.begin_close();
    endpoints.close();
    let (_, joined) = poll_fn(|cx| {
        for d in &mut drivers {
            d.service_closing(cx, Instant::now());
        }
        owner.poll_join_plane(cx)
    })
    .await?;
    joined?;
    worker.join().await?;
    assert_eq!(edges.handoff_attempted.fragment, 2);
    assert_eq!(edges.handoff_accepted.fragment, 2);
    assert_eq!(edges.handoff_attempted.tcp, 0);
    let wire = serde_json::json!(crate::stats::read::XdpWire(diag, true));
    assert_eq!(wire["handoff_edges"][0][0]["received"], "2");
    assert_eq!(
        wire["worker_edges"][0]["ingress"]["mailbox_received"]["fragment"],
        "2"
    );
    Ok(())
}
