use super::*;
use honk_io::epoll::Poller;
use honk_netstack::wire::tcp;

pub(super) fn bind_poller(driver: &mut PacketDriver) -> Poller {
    let poll = Poller::new(&driver.owner_scope().budget(), 0).unwrap();
    driver.bind_worker_epoll(poll.fd.clone(), 0, None).unwrap();
    poll
}

pub(super) fn physical() -> (PacketScope, PacketOwner, PacketDriver) {
    physical_with_bulk(1)
}

pub(super) fn physical_with_bulk(bulk_frames: usize) -> (PacketScope, PacketOwner, PacketDriver) {
    let budget = MemoryBudget::new(32 << 20);
    let (realm, mut owners) = capture_realm(1280, 64, bulk_frames, 1, 1, &budget).unwrap();
    let scope = realm.owner(0).unwrap().clone();
    let owner = owners.pop().unwrap();
    let mut driver = owner.hand_off();
    assert!(scope.0.protocol().unwrap().stack.is_some());
    driver.make_local(1).unwrap();
    assert!(scope.0.protocol().is_none());
    assert!(driver.make_local(1).is_err());
    (scope, owner, driver)
}

fn take(driver: &mut PacketDriver, class: TxClass) -> OutputLease {
    let mut output = [None];
    assert!(matches!(
        driver.poll_outputs_class(&mut Context::from_waker(Waker::noop()), class, &mut output),
        Poll::Ready(Some(1))
    ));
    output[0].take().unwrap()
}

#[tokio::test]
async fn lost_publication_abandons_right_and_joins_real_output_return() {
    let (scope, owner, mut driver) = physical();
    let now = Instant::now();
    let sender = scope.datagram_sender("203.0.113.2:53".parse().unwrap());
    let client = "192.0.2.1:53001".parse().unwrap();
    let mut reply = Box::pin(sender.send_to(b"dns reply", client));
    assert!(futures::poll!(&mut reply).is_pending());
    driver.service(&mut Context::from_waker(Waker::noop()), now);
    assert_eq!(reply.await.unwrap(), 9);
    let output = take(&mut driver, TxClass::Bulk);
    assert!(output.packet().ends_with(b"dns reply"));
    let (tx, rx) = oneshot::channel();
    drop(rx);
    drop(tx.send(driver).expect_err("original unpublished driver"));
    assert!(!owner.reclaim().await);
    let mut joined = Box::pin(owner.run());
    assert!(futures::poll!(&mut joined).is_pending());
    assert!(!scope.0.inner.lock().finished);
    output.release();
    joined.await;
    assert!(scope.0.inner.lock().finished);
    assert_eq!(
        sender.send_to(b"closed", client).await.unwrap_err().kind(),
        io::ErrorKind::ConnectionAborted
    );
}

fn accept(driver: &mut PacketDriver, now: Instant, port: u16) -> (SynInfo, FlowIo) {
    let peer = crate::xdp::routing_input::test_peer(1, 0, [2; 6], 7);
    accept_with_peer(driver, now, port, |_, _| Some(peer.clone()))
}

fn accept_with_peer(
    driver: &mut PacketDriver,
    now: Instant,
    port: u16,
    on_source: impl FnMut(honk_netstack::ValidatedSource, bool) -> Option<PeerHold>,
) -> (SynInfo, FlowIo) {
    let client = SocketAddr::from(([192, 0, 2, 1], port));
    let dst: SocketAddr = "203.0.113.2:443".parse().unwrap();
    let mut syn = [0; 128];
    let n = tcp::emit_packet(
        &mut syn,
        client.ip(),
        dst.ip(),
        &tcp::Header {
            src_port: client.port(),
            dst_port: dst.port(),
            seq: 100,
            ack: 0,
            flags: tcp::SYN,
            window: 4096,
            urgent: 0,
            options: Default::default(),
        },
        [&[], &[]],
    )
    .unwrap();
    driver
        .receive_realm_timed(
            &PhysicalPacket::parse(&syn[..n]),
            now,
            now,
            &mut None,
            false,
            on_source,
        )
        .unwrap();
    driver.poll_accept_local().unwrap().unwrap()
}

#[tokio::test]
async fn cancellation_targets_only_its_shard_and_generation() {
    let budget = MemoryBudget::new(32 << 20);
    let (realm, owners) = capture_realm(1280, 64, 2, 2, 1, &budget).unwrap();
    let mut drivers: Vec<_> = owners.iter().map(PacketOwner::hand_off).collect();
    for driver in &mut drivers {
        driver.make_local(2).unwrap();
    }
    let now = Instant::now();
    let joins: Vec<_> = owners
        .into_iter()
        .map(|owner| {
            tokio::spawn(async move {
                assert!(owner.reclaim().await);
                owner.run().await;
            })
        })
        .collect();
    let (one, first) = accept(&mut drivers[0], now, 41700);
    let (two, second) = accept(&mut drivers[1], now, 41701);
    let stale = first.local().unwrap().clone();
    let mut cx = Context::from_waker(Waker::noop());
    stale.abort();
    drop(first);
    drivers[1].service(&mut cx, now);
    assert_eq!(
        drivers[1]
            .local
            .as_ref()
            .unwrap()
            .inner
            .stack
            .as_ref()
            .unwrap()
            .tcp_state(two.id),
        Some(TcpState::SynReceived)
    );
    drivers[0].service(&mut cx, now);
    let cancelled = drivers[0]
        .local
        .as_ref()
        .unwrap()
        .inner
        .stack
        .as_ref()
        .unwrap()
        .tcp_state(one.id);
    assert!(cancelled.is_none() || cancelled == Some(TcpState::Closed));
    loop {
        drivers[0].service(&mut cx, now);
        let mut released = false;
        for class in [TxClass::Control, TxClass::Bulk] {
            let mut slot = [None];
            while let Poll::Ready(Some(1)) =
                drivers[0].poll_outputs_class(&mut cx, class, &mut slot)
            {
                let mut output = slot[0].take().unwrap().into_owner();
                assert!(drivers[0].complete_local(&mut output));
                released = true;
            }
        }
        if !released {
            break;
        }
    }
    tokio::time::timeout(std::time::Duration::from_secs(1), stale.wait())
        .await
        .unwrap()
        .unwrap();
    let (replacement, next) = accept(&mut drivers[0], now, 41700);
    assert_ne!(replacement.id, one.id);
    stale.abort();
    drivers[0].service(&mut cx, now);
    assert_eq!(
        drivers[0]
            .local
            .as_ref()
            .unwrap()
            .inner
            .stack
            .as_ref()
            .unwrap()
            .tcp_state(replacement.id),
        Some(TcpState::SynReceived)
    );
    drivers[1].service(&mut cx, now);
    assert_eq!(
        drivers[1]
            .local
            .as_ref()
            .unwrap()
            .inner
            .stack
            .as_ref()
            .unwrap()
            .tcp_state(two.id),
        Some(TcpState::SynReceived)
    );
    drop((second, next));
    for scope in realm.owners() {
        scope.shutdown(true);
    }
    for driver in &mut drivers {
        driver.service_closing(&mut cx, now);
    }
    for join in joins {
        join.await.unwrap();
    }
}

#[tokio::test(start_paused = true)]
async fn remote_drain_expiry_aborts_full_tx_after_zero_window_fin() {
    use crate::relay::{self, DrainExpired, RelayProgress};
    use crate::xdp::{ReturnPath, worker::PeerAuthority};
    use honk_netstack::wire::parse_ip;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // The retained FIN acknowledgement may occupy a bulk frame; payload must still have credit.
    let (scope, owner, mut driver) = physical_with_bulk(2);
    let now = Instant::now();
    let mut cx = Context::from_waker(Waker::noop());
    let budget = scope.budget();
    let authority = PeerAuthority::test_open(&budget);
    let path = ReturnPath {
        realm: 1,
        device: 0,
        mac: [2; 6],
        vlan_tci: [7, 0],
        vlan_proto: [0x8100, 0],
        vlan_count: 1,
    };
    let retain = |source, pending| authority.retain(scope.scope(), source, path, now, pending);
    let (syn, mut flow) = accept_with_peer(&mut driver, now, 41322, retain);
    let id = syn.id;
    driver.service(&mut cx, now);
    let syn_ack = take(&mut driver, TxClass::Control);
    let tcp_of = |output: &OutputLease| {
        assert_eq!(output.flow_id(), Some(id));
        assert_eq!(
            output
                .peer_hold()
                .filter(PeerHold::learned)
                .map(|peer| (peer.address(), peer.original_path())),
            Some((syn.client.ip(), path))
        );
        let packet = output.packet();
        let ip = parse_ip(packet).unwrap();
        assert_eq!((ip.src, ip.dst), (syn.original_dst.ip(), syn.client.ip()));
        let segment = &packet[ip.payload];
        assert!(tcp::verify_checksum(ip.src, ip.dst, segment));
        let (header, len) = tcp::parse(segment).unwrap();
        assert_eq!(len, segment.len());
        assert_eq!(header.src_port, syn.original_dst.port());
        assert_eq!(header.dst_port, syn.client.port());
        header
    };
    let header = tcp_of(&syn_ack);
    assert_eq!(header.flags, tcp::SYN | tcp::ACK);
    assert_eq!(header.ack, 101);
    let server_seq = header.seq.wrapping_add(1);
    syn_ack.release();
    let send = |driver: &mut PacketDriver, flags| {
        let mut packet = [0; 80];
        let length = tcp::emit_packet(
            &mut packet,
            syn.client.ip(),
            syn.original_dst.ip(),
            &tcp::Header {
                src_port: syn.client.port(),
                dst_port: syn.original_dst.port(),
                seq: 101,
                ack: server_seq,
                flags,
                window: 0,
                urgent: 0,
                options: Default::default(),
            },
            [&[], &[]],
        )
        .unwrap();
        let (rx, report, _) = driver
            .receive_realm_timed(
                &PhysicalPacket::parse(&packet[..length]),
                now,
                now,
                &mut None,
                false,
                retain,
            )
            .unwrap();
        assert_eq!(rx, Rx::Consumed);
        assert!(report.taken_over);
    };
    {
        let mut established = std::pin::pin!(flow.local().unwrap().wait_established());
        assert!(futures::poll!(&mut established).is_pending());
        send(&mut driver, tcp::ACK);
        driver.finish_turn(&mut cx, now);
        assert!(matches!(
            futures::poll!(&mut established),
            Poll::Ready(Ok(()))
        ));
    }
    let progress = RelayProgress {
        upload: Arc::new(AtomicU64::new(0)),
        download: Arc::new(AtomicU64::new(0)),
        outbound: None,
        first_response: None,
        on_transfer: None,
    };
    {
        let counters = remote::RemoteCounters {
            download: Arc::clone(&progress.download),
            outbound: None,
            observe_live: false,
        };
        let mut attach = std::pin::pin!(flow.attach_remote_with(Some(counters)));
        assert!(futures::poll!(&mut attach).is_pending());
        driver.service(&mut cx, now);
        attach.await.unwrap();
    }
    let poll_packet = |driver: &mut PacketDriver, cx: &mut Context<'_>| {
        for class in [TxClass::Control, TxClass::Bulk] {
            let mut out = [None];
            match driver.poll_outputs_class(cx, class, &mut out) {
                Poll::Ready(Some(1)) => return Poll::Ready(out[0].take().unwrap()),
                Poll::Pending => (),
                other => panic!("unexpected {class:?} output state: {other:?}"),
            }
        }
        Poll::Pending
    };
    async fn on_owner_wake<T>(
        mut service: impl FnMut(&mut Context<'_>) -> Poll<T>,
    ) -> Result<T, tokio::time::error::Elapsed> {
        struct OutputWake(Notify);
        impl Wake for OutputWake {
            fn wake(self: Arc<Self>) {
                self.wake_by_ref();
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.notify_one();
            }
        }

        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        for _ in 0..BATCH {
            let signal = Arc::new(OutputWake(Notify::new()));
            let waker = Waker::from(Arc::clone(&signal));
            if let Poll::Ready(output) = service(&mut Context::from_waker(&waker)) {
                return Ok(output);
            }
            // The deadline may poll the notification, never another device turn.
            tokio::time::timeout_at(deadline, signal.0.notified()).await?;
        }
        panic!("owner woke without producing output");
    }
    let next_packet = async |driver: &mut PacketDriver| {
        on_owner_wake(|cx| {
            driver.service(cx, now);
            poll_packet(driver, cx)
        })
        .await
    };
    send(&mut driver, tcp::FIN | tcp::ACK);
    let held = next_packet(&mut driver).await.expect("FIN acknowledgement");
    let ack = tcp_of(&held);
    assert_eq!((ack.flags, ack.ack), (tcp::ACK, 102));
    assert!(poll_packet(&mut driver, &mut cx).is_pending());
    assert_eq!(
        driver
            .local
            .as_ref()
            .unwrap()
            .inner
            .stack
            .as_ref()
            .unwrap()
            .tcp_state(id),
        Some(TcpState::CloseWait)
    );

    let accepted = flow.remote_progress().unwrap();
    let mut retirement = flow.retirement();
    let before = budget.used();
    let (proxy, mut upstream) = tokio::io::duplex(256 << 10);
    upstream.write_all(&vec![7; 256 << 10]).await.unwrap();
    let committed = {
        let enqueued = Arc::new(AtomicU64::new(0));
        let enqueued_writes = Arc::clone(&enqueued);
        let (client_rd, client_wr) = flow.split_remote_mut().unwrap();
        let client_wr = relay::RelayIo::wrap(
            client_wr.funded_download(budget.reserve(remote::LOOKAHEAD_MEMORY).unwrap()),
            Arc::default(),
            None,
            None,
            Some(Arc::new(move |_, bytes| {
                enqueued_writes.fetch_add(bytes, Ordering::Relaxed);
            })),
            false,
        );
        let mut relay = std::pin::pin!(relay::relay_remote_tcp(
            (client_rd, client_wr),
            proxy,
            (syn.client, syn.original_dst),
            &progress,
            || accepted.snapshot().0,
        ));
        assert!(futures::poll!(&mut relay).is_pending());
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), upstream.read_u8())
                .await
                .unwrap()
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof,
        );
        // Fill both buffering frontiers without advancing the packet clock or opening the window.
        for _ in 0..4 {
            driver.service(&mut cx, now);
            assert!(futures::poll!(&mut relay).is_pending());
        }
        driver.service(&mut cx, now);
        let committed = accepted.snapshot().0;
        assert!(committed > 0);
        let local = driver.local.as_ref().unwrap();
        let index = local.active_slot(id).unwrap();
        assert!(
            local.bindings[index]
                .as_ref()
                .unwrap()
                .remote
                .as_ref()
                .unwrap()
                .tx_pending()
        );
        assert!(enqueued.load(Ordering::Relaxed) > committed);
        assert_eq!(progress.download.load(Ordering::Relaxed), committed);
        let ledger = &mut driver.local.as_mut().unwrap().inner.ledger;
        let spare = ledger
            .reserve_tx(TxClass::Bulk)
            .expect("independent bulk credit");
        ledger.cancel_tx(spare).unwrap();
        assert!(poll_packet(&mut driver, &mut cx).is_pending());
        assert!(budget.used() > before);
        let error = tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .unwrap()
            .unwrap_err();
        assert!(error.is::<DrainExpired>());
        committed
    };

    flow.abort();
    let reset = next_packet(&mut driver).await.expect("abort reset");
    assert_ne!(tcp_of(&reset).flags & tcp::RST, 0);
    let owned_outputs = |driver: &PacketDriver| {
        driver
            .local
            .as_ref()
            .unwrap()
            .inner
            .ledger
            .outstanding_tx()
            .filter(|output| output.owner == Some(id))
            .count()
    };
    assert_eq!(owned_outputs(&driver), 2);
    assert!(futures::poll!(std::pin::pin!(retirement.wait())).is_pending());
    reset.release();
    driver.service(&mut cx, now);
    assert_eq!(owned_outputs(&driver), 1);
    assert!(accepted.finished());
    assert_eq!(accepted.snapshot().0, committed);
    scope.0.local.get().unwrap().pool.drain();
    assert!(budget.used() <= before);
    assert!(futures::poll!(std::pin::pin!(retirement.wait())).is_pending());
    held.release();
    driver.service(&mut cx, now);
    scope.0.local.get().unwrap().deliver_callbacks();
    tokio::time::timeout(Duration::from_secs(1), retirement.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(owned_outputs(&driver), 0);
    scope.shutdown(true);
    driver.service_closing(&mut cx, now);
    assert!(
        tokio::time::timeout(Duration::from_secs(1), owner.reclaim())
            .await
            .unwrap()
    );
    owner.run().await;

    let mut silent_turns = 0;
    let silent = on_owner_wake(|_| {
        silent_turns += 1;
        if silent_turns == 1 {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
    .await;
    assert!(silent.is_err(), "deadline supplied a device turn");
    assert_eq!(silent_turns, 1);
}

#[tokio::test]
async fn dropped_tcp_handoff_wakes_only_after_original_output_returns() {
    let (scope, owner, mut driver) = physical();
    let now = Instant::now();
    let (syn, mut flow) = accept(&mut driver, now, 41323);
    let mut guard = flow.retirement();
    let (ack, done) = oneshot::channel();
    flow.set_retirement_callback(move || {
        let _ = ack.send(());
    })
    .unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    driver.service(&mut cx, now);
    let held = take(&mut driver, TxClass::Control);
    assert_eq!(held.flow_id(), Some(syn.id));
    let (publish, rx) = oneshot::channel();
    drop(rx);
    drop(publish.send(flow).unwrap_err());
    scope.shutdown(true);
    driver.service_closing(&mut cx, now);
    assert!(futures::poll!(Box::pin(guard.wait())).is_pending());
    assert!(scope.0.inner.lock().rights == Rights::Driven);
    held.release();
    driver.service_closing(&mut cx, now);
    assert!(owner.reclaim().await);
    done.await.unwrap();
    guard.wait().await.unwrap();
    drop(driver);
    assert!(scope.0.inner.lock().rights == Rights::Task);
    assert!(catch_unwind(AssertUnwindSafe(|| owner.hand_off())).is_err());
    owner.run().await;
}

#[tokio::test]
async fn realm_reply_and_cq_belong_to_the_original_worker() {
    let budget = MemoryBudget::new(32 << 20);
    let (realm, owners) = capture_realm(1280, 64, 2, 2, 1, &budget).unwrap();
    let mut drivers: Vec<_> = owners.iter().map(PacketOwner::hand_off).collect();
    for driver in &mut drivers {
        driver.make_local(2).unwrap();
    }
    let client = (1..=254)
        .map(|n| SocketAddr::from(([192, 0, 2, n], 53001)))
        .find(|a| realm.worker_for_udp(*a) == 1)
        .unwrap();
    let sender = realm.datagram_sender("203.0.113.2:53".parse().unwrap());
    let mut send = Box::pin(sender.send_to(b"owner one", client));
    assert!(futures::poll!(&mut send).is_pending());
    let mut cx = Context::from_waker(Waker::noop());
    let now = Instant::now();
    drivers[0].service(&mut cx, now);
    assert!(futures::poll!(&mut send).is_pending());
    drivers[1].service(&mut cx, now);
    assert_eq!(send.await.unwrap(), 9);
    let lease = take(&mut drivers[1], TxClass::Bulk);
    let len = lease.transmit().len;
    let mut actual = lease.into_owner();
    assert!(!drivers[0].complete_local(&mut actual));
    assert!(actual.cpu_bytes(len).unwrap().ends_with(b"owner one"));
    for scope in realm.owners() {
        scope.shutdown(true);
    }
    for driver in &mut drivers {
        driver.service_closing(&mut cx, now);
    }
    assert!(realm.owners()[0].0.inner.lock().finished);
    assert!(!realm.owners()[1].0.inner.lock().finished);
    assert!(drivers[1].complete_local(&mut actual));
    drivers[1].service_closing(&mut cx, now);
    for owner in owners {
        assert!(owner.reclaim().await);
        owner.run().await;
    }
}

#[tokio::test]
async fn local_turn_wakes_for_late_tx_but_not_drained_tx() {
    let (scope, owner, mut driver) = physical();
    let now = Instant::now();
    let wake = Arc::new(TurnWake::default());
    let waker = Waker::from(Arc::clone(&wake));
    let mut cx = Context::from_waker(&waker);
    let mut packet = [0; 1280];

    driver.begin_local_turn(&cx, now);
    driver.begin_turn(now);
    let (syn, first) = accept(&mut driver, now, 41000);
    let MaterializedOutput::Packet(mut output) = driver
        .materialize_into(now, TxClass::Control, &mut packet)
        .unwrap()
    else {
        panic!("the original SYN-ACK must be emitted");
    };
    assert_eq!(output.owner.flow_id(), Some(syn.id));
    assert_eq!(output.destination, syn.client.ip());
    for class in [TxClass::Control, TxClass::Bulk] {
        assert!(matches!(
            driver.materialize_into(now, class, &mut packet).unwrap(),
            MaterializedOutput::Idle
        ));
    }
    wake.0.store(false, Ordering::Relaxed);
    driver.finish_turn(&mut cx, now);
    assert!(!wake.0.load(Ordering::Relaxed), "drained TX hint");
    assert!(driver.deadline().is_some_and(|due| due > now));
    assert_eq!(scope.stats().unwrap().tx_packets, 1);

    driver.begin_local_turn(&cx, now);
    driver.begin_turn(now);
    for class in [TxClass::Control, TxClass::Bulk] {
        assert!(matches!(
            driver.materialize_into(now, class, &mut packet).unwrap(),
            MaterializedOutput::Idle
        ));
    }
    let (_, late) = accept(&mut driver, now, 41001);
    assert_eq!(scope.stats().unwrap().flows, 1);
    wake.0.store(false, Ordering::Relaxed);
    driver.finish_turn(&mut cx, now);
    assert!(wake.0.load(Ordering::Relaxed), "late SYN-ACK");
    assert_eq!(scope.stats().unwrap().flows, 2);

    assert!(driver.complete_local(&mut output.owner));
    drop((first, late));
    scope.shutdown(true);
    driver.service_closing(&mut cx, now);
    assert!(owner.reclaim().await);
    owner.run().await;
}

#[tokio::test]
async fn local_turn_defers_late_replies_until_the_next_standalone_poll() {
    let (scope, owner, mut driver) = physical();
    let _poll = bind_poller(&mut driver);
    let shared = scope.0.local.get().unwrap();
    let now = Instant::now();
    let wake = Arc::new(TurnWake::default());
    let waker = Waker::from(Arc::clone(&wake));
    let mut cx = Context::from_waker(&waker);
    let sender = scope.datagram_sender("203.0.113.9:53".parse().unwrap());
    let client = "192.0.2.1:40000".parse().unwrap();

    driver.begin_local_turn(&cx, now);
    driver.begin_turn(now);
    let mut reply = Box::pin(sender.send_to(b"first", client));
    assert!(futures::poll!(&mut reply).is_pending());
    assert!(wake.0.swap(false, Ordering::Relaxed));
    let (_, first_flow) = accept(&mut driver, now, 41001);
    let fragments = crate::xdp::routing_input::test_fragments();
    assert!(
        driver
            .reassemble_for_dispatch_with_peer(&fragments[0], now, now, None)
            .unwrap()
            .is_none()
    );
    driver.poll_local_io_sync(&mut cx, now).unwrap();
    driver.finish_turn(&mut cx, now);
    assert!(shared.has_replies.load(Ordering::Acquire));
    assert!(futures::poll!(&mut reply).is_pending());
    assert_eq!(scope.stats().unwrap().flows, 1);

    driver.poll_local_io_sync(&mut cx, now).unwrap();
    assert!(matches!(futures::poll!(&mut reply), Poll::Ready(Ok(5))));
    assert!(!shared.has_replies.load(Ordering::Acquire));
    let held = take(&mut driver, TxClass::Bulk);
    let mut next = Box::pin(sender.send_to(b"second", client));
    assert!(futures::poll!(&mut next).is_pending());
    driver.poll_local_io_sync(&mut cx, now).unwrap();
    assert!(shared.has_replies.load(Ordering::Acquire));
    held.release();
    assert!(shared.has_returns.load(Ordering::Acquire));
    driver.poll_local_io_sync(&mut cx, now).unwrap();
    assert!(matches!(futures::poll!(&mut next), Poll::Ready(Ok(6))));
    assert!(!shared.has_replies.load(Ordering::Acquire));
    assert!(!shared.has_returns.load(Ordering::Acquire));
    driver.begin_turn(now);
    take(&mut driver, TxClass::Bulk).release();
    wake.0.store(false, Ordering::Relaxed);
    driver.finish_turn(&mut cx, now);
    assert!(wake.0.load(Ordering::Relaxed));
    assert!(shared.has_returns.load(Ordering::Acquire));

    driver.begin_local_turn(&cx, now);
    assert!(!shared.has_returns.load(Ordering::Acquire));
    let mut interrupted = Box::pin(sender.send_to(b"third", client));
    assert!(futures::poll!(&mut interrupted).is_pending());
    driver.interrupt_turn(&cx);
    driver.poll_local_io_sync(&mut cx, now).unwrap();
    assert!(matches!(
        futures::poll!(&mut interrupted),
        Poll::Ready(Ok(5))
    ));
    take(&mut driver, TxClass::Bulk).release();
    let (_, flow) = accept(&mut driver, now, 41000);
    driver.poll_local_io_sync(&mut cx, now).unwrap();
    assert_eq!(scope.stats().unwrap().flows, 2);
    assert!(!scope.is_protocol_quiescent());
    drop((first_flow, flow));
    scope.shutdown(true);
    driver.service_closing(&mut cx, now);
    assert!(scope.is_protocol_quiescent());
    assert!(owner.reclaim().await);
    owner.run().await;
}

#[tokio::test]
async fn cancelled_replies_refund_bytes_and_frames_without_granting_output() {
    let (scope, owner, mut driver) = physical();
    let shared = scope.0.local.get().unwrap();
    let client: SocketAddr = "192.0.2.1:40000".parse().unwrap();
    let sender = scope.datagram_sender("203.0.113.9:53".parse().unwrap());
    let payload = vec![0; UDP_BYTES / 4];
    let mut pending = Vec::new();
    for _ in 0..4 {
        let mut send = Box::pin(sender.send_to(&payload, client));
        assert!(futures::poll!(&mut send).is_pending());
        pending.push(send);
    }
    assert_eq!(
        sender.send_to(b"full", client).await.unwrap_err().kind(),
        io::ErrorKind::OutOfMemory
    );
    drop(pending);
    assert!(!shared.has_replies.load(Ordering::Acquire));
    driver.service(&mut Context::from_waker(Waker::noop()), Instant::now());
    assert_eq!(driver.local.as_ref().unwrap().inner.queued, 0);
    assert!(!shared.has_replies.load(Ordering::Acquire));
    let mut frames = Vec::new();
    for _ in 0..UDP_FRAMES {
        let mut send = Box::pin(sender.send_to(&[], client));
        assert!(futures::poll!(&mut send).is_pending());
        frames.push(send);
    }
    assert_eq!(
        sender.send_to(&[], client).await.unwrap_err().kind(),
        io::ErrorKind::OutOfMemory
    );
    scope.shutdown(true);
    assert!(!shared.has_replies.load(Ordering::Acquire));
    for reply in frames {
        assert_eq!(
            reply.await.unwrap_err().kind(),
            io::ErrorKind::ConnectionAborted
        );
    }
    driver.service_closing(&mut Context::from_waker(Waker::noop()), Instant::now());
    assert!(owner.reclaim().await);
    owner.run().await;
}

impl PacketDriver {
    pub(crate) fn has_binding(&self, id: FlowId) -> bool {
        self.local
            .as_ref()
            .unwrap()
            .bindings
            .iter()
            .flatten()
            .any(|b| b.handle.0.id == id)
    }
    pub(crate) fn attached_flow(&self) -> Option<FlowId> {
        let owner = self.local.as_ref()?;
        owner
            .bindings
            .iter()
            .flatten()
            .find(|b| b.direct.is_some())
            .map(|b| b.handle.0.id)
    }
}

#[test]
fn bare_profile_startup_budget_bound() {
    let budget = MemoryBudget::new(24 << 20);
    let profile = LocalOwnerProfile::bare_tun(&budget);
    assert_eq!(profile.direct_tcp_slots, 256);
    assert_eq!(profile.replies_slots, 64);
    assert_eq!(profile.replies_live_cap, 512 << 10);
    assert_eq!(profile.replies_cache_cap, 128 << 10);
    assert_eq!(profile.remote_pool_cap, 256 << 10);
    assert!(profile.deferred_syn && !profile.physical && !profile.direct_udp.allow_uring);
    assert_eq!(profile.local_tcp_slots, 0);
    #[cfg(feature = "embedded")]
    assert_eq!(profile.udp_refuse_cap, 64);
    assert!(size_of::<Binding>() <= 152);
    assert!(size_of::<FlowSignal>() <= 168);
}

impl PacketDriver {
    pub(crate) fn use_one_tun_tcp_slot(&mut self, poll: &Poller) -> io::Result<()> {
        let owner = self.local.as_mut().unwrap();
        let mut reactor =
            DirectReactor::new_unbound(1, |bytes| self.scope.0.budget.reserve(bytes))?;

        reactor.bind_worker_epoll(poll.fd.clone(), 0)?;
        owner.direct = reactor;
        Ok(())
    }
}

#[cfg(feature = "embedded")]
mod refusals {
    use super::*;

    fn bare() -> (PacketScope, PacketOwner, PacketDriver, Poller) {
        let budget = MemoryBudget::new(24 << 20);
        let (scope, owner) = PacketScope::bare_tun(65535, &budget).unwrap();
        let mut driver = owner.hand_off();
        let poll = driver.bind_bare(&budget);
        assert!(driver.local.as_ref().unwrap().inner.tun_payload.is_none());
        (scope, owner, driver, poll)
    }

    fn refuse(shared: &LocalShared) {
        shared.refuse(
            &[0; 64],
            honk_outbound::util::current_network_epoch(),
            honk_netstack::UdpRefuse::HostUnreachable,
            &Arc::default(),
        );
    }

    #[tokio::test]
    async fn shutdown_refunds_queued_refusal_before_owner_drop() {
        let (scope, owner, driver, poll) = bare();
        let shared = scope.0.local.get().unwrap();
        let before = scope.budget().used();
        refuse(shared);
        assert_eq!(scope.budget().used(), before + 64);
        shared.shutdown(true);
        assert_eq!(scope.budget().used(), before);
        assert!(!shared.has_udp_refuses.load(Ordering::Acquire));
        drop((driver, poll));
        owner.run().await;
    }

    #[tokio::test]
    async fn refusal_before_unarmed_registration_wakes_owner() {
        let (scope, owner, mut driver, poll) = bare();
        let local = driver.local.as_mut().unwrap();
        let shared = scope.0.local.get().unwrap();
        let now = Instant::now();
        local.start_turn(&scope, now, None);
        refuse(shared);
        let waker = Waker::from(poll.wake.clone());
        assert!(!poll.wake.is_pending());
        local.finish_turn(&scope, &Context::from_waker(&waker), now, false);
        assert!(poll.wake.is_pending());
        local.start_turn(&scope, now, None);
        assert!(!shared.has_udp_refuses.load(Ordering::Acquire));
        scope.shutdown(true);
        drop((driver, poll));
        owner.run().await;
    }
}

fn drain_outputs(driver: &mut PacketDriver, cx: &mut Context<'_>) -> usize {
    let mut count = 0;
    let mut out = [None];
    for class in [TxClass::Control, TxClass::Bulk] {
        while matches!(
            driver.poll_outputs_class(cx, class, &mut out),
            Poll::Ready(Some(1))
        ) {
            out[0].take().unwrap().release();
            count += 1;
        }
    }
    count
}

#[tokio::test]
async fn aliased_flow_retires_when_stack_slot_reused_before_close() {
    let (scope, owner, mut driver) = physical();
    let now = Instant::now();
    let mut cx = Context::from_waker(Waker::noop());

    let (syn1, mut flow1) = accept(&mut driver, now, 40001);
    let mut retirement1 = flow1.retirement();
    let retired1 = Arc::new(AtomicBool::new(false));
    let flag1 = Arc::clone(&retired1);
    retirement1
        .on_retired(move || flag1.store(true, Ordering::Release))
        .unwrap();

    // Emit SYN-ACK so tcp_abort queues an RST and frees the stack slot once drained.
    driver.service(&mut cx, now);
    assert_eq!(drain_outputs(&mut driver, &mut cx), 1);

    // Abort without closing yet, then drain the RST so honk-netstack frees idx 0.
    retirement1.abort();
    driver.service(&mut cx, now);
    driver.service(&mut cx, now);
    assert_eq!(drain_outputs(&mut driver, &mut cx), 1);
    driver.service(&mut cx, now);

    // Next connection reuses the same stack index, moving syn1.id into retiring_aliases.
    let (syn2, mut flow2) = accept(&mut driver, now, 40002);
    assert_eq!(syn2.id.index(), syn1.id.index());
    assert_ne!(syn2.id, syn1.id);
    {
        let local = driver.local.as_ref().unwrap();
        assert!(local.active_slot(syn1.id).is_none());
        assert!(local.inner.slot_index(syn1.id).is_some());
    }

    // Closing the aliased flow must still service CLOSE, retire, and fire its callback.
    let mut retire1 = Box::pin(flow1.retire());
    assert!(futures::poll!(&mut retire1).is_pending());
    driver.service(&mut cx, now);
    scope.0.local.get().unwrap().deliver_callbacks();
    assert!(
        retired1.load(Ordering::Acquire),
        "aliased flow callback did not run"
    );
    assert!(
        futures::poll!(&mut retire1).is_ready(),
        "aliased flow retirement stalled after stack slot reuse"
    );
    assert!(futures::poll!(Box::pin(retirement1.wait())).is_ready());

    // Shutdown must wake a parked worker waker and finish cleanly.
    let woke = Arc::new(AtomicBool::new(false));
    let waker = {
        struct FlagWaker(Arc<AtomicBool>);
        impl Wake for FlagWaker {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::Release);
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.store(true, Ordering::Release);
            }
        }
        Waker::from(Arc::new(FlagWaker(Arc::clone(&woke))))
    };
    let mut wake_cx = Context::from_waker(&waker);
    driver.service(&mut wake_cx, now);
    woke.store(false, Ordering::Release);
    scope.shutdown(true);
    assert!(
        woke.load(Ordering::Acquire),
        "LocalShared::shutdown did not wake worker"
    );

    flow2.abort();
    driver.service_closing(&mut wake_cx, now);
    assert!(owner.reclaim().await);
    owner.run().await;
}

#[tokio::test]
async fn flow_abort_sets_abort_and_close_atomically() {
    let (scope, owner, mut driver) = physical();
    let now = Instant::now();
    let mut cx = Context::from_waker(Waker::noop());

    let (syn, mut flow) = accept(&mut driver, now, 40010);
    driver.service(&mut cx, now);
    assert_eq!(drain_outputs(&mut driver, &mut cx), 1);

    let local = flow.local().expect("local flow").clone();
    flow.abort();
    assert_eq!(
        local.0.flags.load(Ordering::Acquire) & (ABORT | CLOSE),
        ABORT | CLOSE
    );

    driver.service(&mut cx, now);
    driver.service(&mut cx, now);
    assert_eq!(drain_outputs(&mut driver, &mut cx), 1);
    driver.service(&mut cx, now);
    scope.0.local.get().unwrap().deliver_callbacks();
    assert!(
        local.0.status.load(Ordering::Acquire) & RETIRED != 0,
        "aborted flow {:?} did not retire cleanly",
        syn.id
    );

    scope.shutdown(true);
    driver.service_closing(&mut cx, now);
    assert!(owner.reclaim().await);
    owner.run().await;
}
