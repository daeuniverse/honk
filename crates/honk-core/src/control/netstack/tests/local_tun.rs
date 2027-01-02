use super::*;
use crate::control::netstack::direct_reply::DirectReplySink;
use honk_io::epoll::Poller;
use std::sync::atomic::AtomicBool;

fn queue() -> (PacketDriver, PacketOwner, Poller) {
    queue_with(CongestionControl::Cubic)
}

fn queue_with(cc: CongestionControl) -> (PacketDriver, PacketOwner, Poller) {
    let budget = MemoryBudget::new(64 << 20);
    let (realm, mut owners) = capture_tun_realm(
        1500,
        1,
        TxCaps {
            uso4: true,
            ..TxCaps::NONE
        },
        cc,
        &budget,
    )
    .unwrap();
    let gate = Arc::new(AtomicBool::new(false));
    realm.install_admission_fence(gate.clone()).unwrap();
    let owner = owners.pop().unwrap();
    let mut driver = owner.hand_off();
    let floor = driver
        .make_local_tun(1)
        .expect("single-queue configured slots");
    let per_slot = driver
        .local
        .as_ref()
        .unwrap()
        .inner
        .stack
        .as_ref()
        .unwrap()
        .passive_floor_bytes();
    assert_eq!(
        floor.bytes(),
        driver.scope.0.device.configured_slots * per_slot
    );
    println!(
        "TCP floor reserved={} used={}",
        floor.bytes(),
        budget.used()
    );
    let poll = Poller::new(&budget, 1).unwrap();
    driver.bind_worker_epoll(poll.fd.clone(), 0, None).unwrap();
    gate.store(true, Ordering::Release);
    driver.owner_scope().open_admission_if(|| true).unwrap();
    (driver, owner, poll)
}

async fn stop(mut driver: PacketDriver, owner: PacketOwner, poll: Poller) {
    let budget = driver.owner_scope().budget();
    driver.owner_scope().shutdown(true);
    for _ in 0..8 {
        driver.service_closing(&mut context(), Instant::now());
        if driver.owner_scope().0.inner.lock().finished {
            break;
        }
    }
    assert!(
        driver.owner_scope().0.inner.lock().finished,
        "local retirement failed"
    );
    assert!(owner.reclaim().await);
    owner.run().await;
    drop((driver, poll));
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn busy_tun_turn_resumes_short_bbr_reader_alongside_bulk() {
    use crate::control::direct_io::tcp::tests::{
        attach_with_live_observation, attachment_fd, wait_for_fd,
    };
    use std::io::Write;

    let (mut driver, owner, poll) = queue_with(CongestionControl::Bbr);
    let mut now = Instant::now();
    let mut flows = Vec::new();
    let mut events = [libc::epoll_event { events: 0, u64: 0 }; 16];
    for port in 32100..32104 {
        let client = SocketAddr::from(([192, 0, 2, 1], port));
        let syn = segment_with_options(
            client,
            111,
            0,
            tcp::SYN,
            &[],
            tcp::Options {
                mss: Some(1460),
                wscale: Some(7),
                sack_permitted: true,
                ..Default::default()
            },
        );
        driver
            .receive_tun_local(&syn, RxMeta::VERIFY, now, now)
            .unwrap();
        let (_, flow) = driver.poll_accept_local().unwrap().unwrap();
        let mut ack = None;
        crate::tun::pump::write_output_turn::<true>(
            std::slice::from_mut(&mut driver),
            &mut 0,
            None,
            now,
            || true,
            |header, _, _| {
                let (syn_ack, _) = tcp::parse(&header[20..]).unwrap();
                ack = Some(segment(
                    client,
                    112,
                    syn_ack.seq.wrapping_add(1),
                    tcp::ACK,
                    &[],
                ));
                Ok(())
            },
        )
        .unwrap();
        now += Duration::from_micros(50);
        driver
            .receive_tun_local(&ack.unwrap(), RxMeta::VERIFY, now, now)
            .unwrap();
        driver.poll_local_io_sync(&mut context(), now).unwrap();
        let (attach, observer, peer, progress) =
            attach_with_live_observation(&driver.scope.budget(), false);
        let fd = attachment_fd(&attach);
        flow.local().unwrap().submit_direct(attach).unwrap();
        driver.poll_local_io_sync(&mut context(), now).unwrap();
        flows.push((flow, observer, peer, progress, fd));
    }
    let bulk = vec![1; 128 << 10];
    // Three readers retain socket readiness on Stack credit exhaustion. The last
    // exhausts its input and needs a fresh EPOLLIN, not another Stack wake.
    for (i, (_, _, peer, _, fd)) in flows.iter_mut().enumerate() {
        peer.write_all(if i == 3 { b"x" } else { &bulk }).unwrap();
        wait_for_fd(*fd, libc::POLLIN);
    }
    let mut service = |driver: &mut PacketDriver, poll_ready: bool| {
        if poll_ready {
            let n = poll.poll_nonblocking(&mut events).unwrap();
            for e in &events[..n] {
                driver.direct_socket_ready(e.u64, e.events);
            }
        }
        driver.poll_local_io_sync(&mut context(), now).unwrap()
    };
    assert!(service(&mut driver, true));
    assert_eq!(driver.direct_epoll_waiters(), 1);
    let (_, _, peer, counts, fd) = &mut flows[3];
    assert_eq!(counts.download.load(Ordering::Relaxed), 1);
    peer.write_all(b"y").unwrap();
    wait_for_fd(*fd, libc::POLLIN);
    let due = driver.tun_poll_due(1);
    service(&mut driver, due);
    assert_eq!(
        counts.download.load(Ordering::Relaxed),
        2,
        "busy TUN skipped the refilled Direct reader"
    );
    drop(flows);
    stop(driver, owner, poll).await;
}

#[tokio::test]
async fn local_tun_syn_admits_reaps_expired_and_retains_tcp() {
    let (mut driver, owner, poll) = queue();
    let dst = "203.0.113.9:443".parse().unwrap();
    let now = Instant::now();
    for port in [32100, 32101] {
        let client = SocketAddr::from(([192, 0, 2, 1], port));
        let syn = segment(client, 111, 0, tcp::SYN, &[]);
        let (rx, _, _) = driver
            .receive_tun_local(&syn, RxMeta::VERIFY, now, now)
            .unwrap();
        assert_eq!(rx, Rx::Consumed);
        assert!(
            driver.scope.retains_tcp(client, dst),
            "local SYN lost tuple pin"
        );
        assert!(driver.scope.retains_source(client.ip()));
        if port == 32100 {
            let (_, flow) = driver
                .poll_accept_local()
                .unwrap()
                .expect("bound first SYN");
            assert!(flow.is_local());
            drop(flow);
        }
    }
    let later = now + Duration::from_secs(180);
    driver.service_closing(&mut context(), later);
    let expired = "192.0.2.1:32101".parse().unwrap();
    assert!(
        !driver.scope.retains_tcp(expired, dst),
        "expired half-open still pinned"
    );
    assert_eq!(driver.local.as_ref().unwrap().inner.pending_routing, 0);
    stop(driver, owner, poll).await;
}

#[tokio::test]
async fn local_tun_uso_error_reaches_prefix_not_refused_suffix() {
    use io::ErrorKind::{ConnectionAborted, InvalidInput};
    let (mut driver, owner, poll) = queue();
    let client = "192.0.2.1:4041".parse().unwrap();
    // A family mismatch fails the whole USO prefix. The longer third datagram
    // cannot join that prefix and is refused without a second send.
    let sender = driver
        .scope
        .datagram_sender("[2001:db8::9]:443".parse().unwrap());
    let mut batch = Box::pin(sender.send_batch(&[b"abc", b"def", b"longer"], client));
    assert!(futures::poll!(&mut batch).is_pending());
    driver.begin_local_turn(&context(), Instant::now());
    assert_eq!(
        driver.scope.reply_errors(),
        [InvalidInput, InvalidInput, ConnectionAborted]
    );
    assert_eq!(batch.await.error.unwrap().kind(), InvalidInput);
    drop(sender);
    stop(driver, owner, poll).await;
}

#[tokio::test]
async fn local_tun_udp_credit_resumes_and_preserves_uso() {
    let (mut driver, owner, poll) = queue();
    let client = "192.0.2.1:4041".parse().unwrap();
    let source = "203.0.113.9:443".parse().unwrap();
    let now = Instant::now();
    let mut input = [0; 64];
    let n = wire::udp::emit_packet(&mut input, client, source, b"abcdefg").unwrap();
    input[26..28].fill(0);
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
    let (rx, _, work) = driver
        .receive_tun_local(&input[..n], meta, now, now)
        .unwrap();
    assert!(
        matches!(rx, Rx::TransparentSplit { size: 3, .. }),
        "partial UDP L4 metadata lost: {rx:?}"
    );
    assert!(work.is_none());
    let work = driver.scope.local_source_work(client).unwrap().unwrap();
    assert!(
        driver.udp_backend().is_some(),
        "native TUN UDP reactor missing"
    );
    assert!(
        work.udp_queue(client).is_some(),
        "plain Direct UDP owner not admitted"
    );
    let sender = driver.scope.datagram_sender_for(source, work).unwrap();
    assert!(sender.supports_uso(client), "TUN USO not advertised");
    let parts: &[&[u8]] = &[b"abc", b"DEF", b"x", b"yy"];
    let receipts = Mutex::new(BatchSend::default());
    let mut submit = Box::pin(sender.send_batch_checked(parts, client, &receipts, &|| true));
    assert!(futures::poll!(&mut submit).is_pending());
    driver.begin_local_turn(&context(), now);
    submit.await.unwrap();
    assert_eq!(receipts.lock().accepted, 4);
    assert_eq!(receipts.lock().bytes, 9);
    let mut sink = DirectReplySink::new(&sender, client, 0).unwrap();
    let waker = Waker::from(poll.wake.clone());
    let mut cx = Context::from_waker(&waker);
    let send = |driver: &mut PacketDriver, sink: &mut DirectReplySink, cx: &mut Context<'_>| {
        let owner = driver.local.as_mut().unwrap();
        sink.submit(
            &parts[..3],
            cx,
            Some(&mut TunReplyCtx {
                inner: &mut owner.inner,
                scope: &driver.scope,
                waiters: &mut owner.local_udp_credit_waiters,
            }),
        )
    };
    for _ in 2..128 {
        assert_eq!(send(&mut driver, &mut sink, &mut cx).accepted, 3);
    }
    assert_eq!(send(&mut driver, &mut sink, &mut cx).accepted, 0);
    poll.wake.drain().unwrap();
    driver
        .write_tun(now, TxClass::Bulk, |packet, _, tx| {
            assert_eq!(&packet[28..tx.len], b"abcDEFx");
            assert_eq!(tx.gso.unwrap().size, 3);
            Ok(())
        })
        .unwrap();
    assert!(
        poll.wake.is_pending(),
        "Bulk release did not wake Direct UDP"
    );
    assert_eq!(send(&mut driver, &mut sink, &mut cx).accepted, 3);
    drop((sink, sender));
    drop(waker);
    assert!(driver.service_closing(&mut context(), now));
    assert!(driver.local.as_ref().unwrap().inner.queued < 128);
    stop(driver, owner, poll).await;
}

#[tokio::test]
async fn local_tun_enobufs_backs_off_without_spin_and_excludes_tx_packets() {
    use crate::tun::pump::write_output_turn;
    let _lock = crate::stats::lock_tun_write_pressure_drops_for_test().await;
    let (mut driver, owner, poll) = queue();
    let client = "192.0.2.1:4041".parse().unwrap();
    let sender = driver
        .scope
        .datagram_sender("203.0.113.9:443".parse().unwrap());
    let sent = Mutex::new(BatchSend::default());
    let packets = [&b""[..]; 6];
    let mut batch = Box::pin(sender.send_batch_checked(&packets, client, &sent, &|| true));
    assert!(futures::poll!(&mut batch).is_pending());
    let waker = Waker::from(poll.wake.clone());
    let mut cx = Context::from_waker(&waker);
    let now = Instant::now();
    driver.begin_local_turn(&cx, now);
    batch.await.unwrap();
    let error = driver
        .write_tun(now, TxClass::Bulk, |_, _, _| {
            Err(io::ErrorKind::WouldBlock.into())
        })
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
    assert_eq!(
        driver.local.as_ref().unwrap().inner.queued,
        6,
        "EAGAIN consumed a lease"
    );
    let mut retry = None;
    let mut streak = 0;
    let mut calls = 0;
    assert!(
        !write_output_turn::<true>(
            std::slice::from_mut(&mut driver),
            &mut 0,
            Some((&mut retry, &mut streak)),
            now,
            || true,
            |_, _, _| {
                calls += 1;
                Err(io::Error::from_raw_os_error(libc::ENOBUFS))
            }
        )
        .unwrap()
    );
    assert_eq!(calls, 4);
    assert!(retry.unwrap() >= now + Duration::from_millis(1));
    // An accepted SYN creates a real Stack TX hint during the output backoff.
    let syn = segment(client, 100, 0, tcp::SYN, &[]);
    driver
        .receive_tun_local(&syn, RxMeta::VERIFY, now, now)
        .unwrap();
    let (_, flow) = driver.poll_accept_local().unwrap().unwrap();
    poll.wake.drain().unwrap();
    let _ = driver.finish_tun_turn(&mut cx, now, false, true);
    assert!(!poll.wake.is_pending(), "deferred TX woke itself");
    assert_eq!(
        driver.scope.stats().unwrap().tx_packets,
        2,
        "pressure drops counted as TX"
    );
    let _ = driver.finish_tun_turn(&mut cx, retry.unwrap(), false, false);
    assert!(
        poll.wake.is_pending(),
        "pressure consumed the pending TX hint"
    );
    drop((flow, sender));
    drop(waker);
    stop(driver, owner, poll).await;
}

impl DirectRelayFence {
    pub(crate) fn hold_for_test(self: &Arc<Self>) -> Option<impl Drop + use<>> {
        self.try_join_lease()
    }
}
