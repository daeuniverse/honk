use super::*;
use honk_netstack::TxCaps;
use nix::sys::socket::{AddressFamily, SockFlag, SockType, socketpair};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::task::{Wake, Waker};

mod vnet_scatter;

fn pair() -> (OwnedFd, UnixStream) {
    let (a, b) = socketpair(
        AddressFamily::Unix,
        SockType::SeqPacket,
        None,
        SockFlag::SOCK_CLOEXEC,
    )
    .unwrap();
    (a, b.into())
}
fn datagram(v6: bool, payload: &[u8]) -> Vec<u8> {
    let (a, b) = if v6 {
        ("[2001:db8::1]:1234", "[2001:db8::2]:2345")
    } else {
        ("192.0.2.1:1234", "198.51.100.1:2345")
    };
    let mut out = vec![0; 48 + payload.len()];
    let n =
        wire::udp::emit_packet(&mut out, a.parse().unwrap(), b.parse().unwrap(), payload).unwrap();
    out.truncate(n);
    out
}
fn tx(len: usize) -> Transmit {
    Transmit {
        len,
        gso: None,
        csum: TxCsum::Full,
        flow: None,
        source: None,
    }
}

#[test]
fn bare_sentinel_refuses_a_valid_looking_truncated_record() {
    let mut buffer = ReceiveBuffer::new(1501, false);
    let packet = datagram(false, &[0; 1473]);
    assert_eq!(packet.len(), 1501);
    buffer.bytes.copy_from_slice(&packet);
    assert!(exact_record(&packet));
    assert_eq!(
        buffer.decode::<false>(1501).unwrap_err().to_string(),
        "TUN record exceeds bare IP representation"
    );
    assert_eq!(
        buffer.decode::<false>(0).unwrap_err().to_string(),
        "TUN packet reader reached EOF"
    );
    assert!(buffer.decode::<false>(1500).unwrap().is_none());
    for v6 in [false, true] {
        let packet = datagram(v6, b"payload");
        buffer.bytes[..packet.len()].copy_from_slice(&packet);
        assert_eq!(
            buffer.decode::<false>(packet.len()).unwrap(),
            Some((packet.as_slice(), RxMeta::VERIFY))
        );
        assert!(buffer.decode::<false>(packet.len() - 1).unwrap().is_none());
    }
    buffer.bytes[0] = 0x11;
    assert!(buffer.decode::<false>(40).unwrap().is_none());
}

#[test]
fn bare_writev_sends_one_exact_record_and_rejects_offload() {
    let (fd, mut peer) = pair();
    peer.set_nonblocking(true).unwrap();
    let mut out = [0; 160];
    for v6 in [false, true] {
        let len = if v6 { 48 } else { 28 };
        let packet = datagram(v6, &[0x5a; 19]);
        let hdr = &packet[..len];
        let payload = &packet[len..];
        let parts = payload.chunks(1).collect::<Vec<_>>();
        assert_eq!(parts.len(), 19);
        write_packet_iov::<false>(fd.as_raw_fd(), hdr, &parts, tx(packet.len())).unwrap();
        let n = peer.read(&mut out).unwrap();
        assert_eq!(&out[..n], packet);
        assert_eq!(record_bytes::<false>(packet.len()), n);
        let mut invalid = tx(packet.len());
        invalid.csum = TxCsum::Partial {
            start: 20,
            offset: 6,
        };
        let gso = honk_netstack::GsoTx {
            kind: GsoKind::UdpL4,
            hdr_len: len as u16,
            size: 5,
        };
        for bad in [
            invalid,
            Transmit {
                gso: Some(gso),
                ..tx(packet.len())
            },
            tx(packet.len() - 1),
        ] {
            assert_eq!(
                write_packet_iov::<false>(fd.as_raw_fd(), hdr, &parts, bad)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidData
            );
        }
        assert!(write_packet_iov::<false>(fd.as_raw_fd(), hdr, &[&[][..]; 20], tx(len)).is_err());
        assert!(
            write_packet_iov::<false>(fd.as_raw_fd(), hdr, &[&payload[..1]], tx(len + 1)).is_err()
        );
        assert_eq!(
            peer.read(&mut out).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
    let (fd, _peer) = UnixStream::pair().unwrap();
    fd.set_nonblocking(true).unwrap();
    nix::sys::socket::setsockopt(&fd, nix::sys::socket::sockopt::SndBuf, &1024).unwrap();
    let packet = datagram(false, &vec![0x19; 60000]);
    assert_eq!(
        write_packet_iov::<false>(
            fd.as_raw_fd(),
            &packet[..28],
            &[&packet[28..]],
            tx(packet.len())
        )
        .unwrap_err()
        .kind(),
        io::ErrorKind::WriteZero
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn bare_seqpacket_pump_drives_both_families_and_releases_owners() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let budget = MemoryBudget::new(24 << 20);
        let (scope, owner) = crate::control::netstack::capture_scope_with_output(
            1500,
            1,
            64,
            1500,
            TxCaps::NONE,
            &budget,
        )
        .unwrap();
        let (endpoints, joined, mut drivers) =
            crate::tun::tests::start_driven_scopes(vec![(scope.clone(), owner)]).await;
        let gate = Arc::new(AtomicBool::new(true));
        let (fd, mut peer) = pair();
        let mut pump = TunPump::from_fd(
            fd,
            1500,
            drivers.pop().unwrap(),
            endpoints,
            scope.scope(),
            gate.clone(),
            &budget,
        )
        .unwrap();
        assert!(pump.direct_fence.is_some() && pump.drivers[0].tun_direct_udp_ready());
        assert_eq!(pump.rx.bytes.len(), 1501);
        assert!(
            budget.limit() - budget.used() >= 4 << 20,
            "mobile flow headroom exhausted: {}",
            budget.used()
        );
        use nix::fcntl::{FcntlArg, OFlag, fcntl};
        assert!(
            OFlag::from_bits_retain(
                fcntl(pump.io.as_ref().unwrap().get_ref(), FcntlArg::F_GETFL).unwrap()
            )
            .contains(OFlag::O_NONBLOCK)
        );
        peer.write_all(b"invalid").unwrap();
        for v6 in [false, true] {
            let mut packet = datagram(v6, b"body");
            *packet.last_mut().unwrap() ^= 1;
            peer.write_all(&packet).unwrap()
        }
        let before = scope.stats().unwrap();
        let sentinel = tokio::time::Instant::now() + Duration::from_secs(60);
        let timer = Some(tokio::time::sleep_until(sentinel));
        tokio::pin!(timer);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(matches!(
            pump.poll_with::<()>(
                &mut cx,
                timer.as_mut(),
                false,
                true,
                |_, _| unreachable!(),
                |_, _, _, _, _, _, _| unreachable!()
            ),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(timer.as_ref().as_pin_ref().unwrap().deadline(), sentinel);
        poll_fn(|cx| {
            if let Poll::Ready(r) = pump.poll_turn(cx, timer.as_mut()) {
                r?;
            }
            let stats = scope.stats().unwrap();
            if stats.rx_packets >= before.rx_packets + 2 {
                Poll::Ready(Ok::<_, anyhow::Error>(()))
            } else {
                Poll::Pending
            }
        })
        .await
        .unwrap();
        assert_eq!(pump.rx.malformed, 1);
        assert_eq!(
            scope.stats().unwrap().drops[honk_netstack::DropReason::Checksum as usize]
                - before.drops[honk_netstack::DropReason::Checksum as usize],
            2
        );
        pump.shutdown().await.unwrap();
        joined.run().await.unwrap();
        assert!(!gate.load(Ordering::Acquire));
        assert_eq!(peer.read(&mut [0; 1]).unwrap(), 0);
        drop(scope);
        assert_eq!(budget.used(), 0);
    })
    .await
    .expect("bare packet pump failed to finish");
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn busy_tun_turns_yield_and_recheck_shutdown() {
    let stop = Arc::new(crate::control::ShutdownIntent::default());
    let signal = stop.clone();
    let mut turns = 0usize;
    let mut polls = 0usize;
    let shutdown = tokio::spawn(async move {
        signal.request();
    });
    poll_fn(|cx| {
        polls += 1;
        poll_turns(cx, |_| {
            if stop.requested() {
                return Poll::Ready(Some(()));
            }
            turns += 1;
            assert!(turns < 10000, "busy turns failed to yield");
            Poll::Ready(None)
        })
    })
    .await;
    shutdown.await.unwrap();
    assert!(polls >= 2 && turns > polls, "turns={turns}, polls={polls}");
}

async fn advance(seconds: u64) {
    tokio::time::advance(Duration::from_secs(seconds)).await;
    tokio::task::yield_now().await;
}

struct Flag(AtomicBool);
impl Wake for Flag {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Release);
    }
}

fn deadline_waker() -> (Arc<Flag>, Waker) {
    let flag = Arc::new(Flag(false.into()));
    (flag.clone(), Waker::from(flag))
}

#[tokio::test(start_paused = true)]
async fn unchanged_deadline_rearms_current_task_without_reset() {
    let timer = None;
    tokio::pin!(timer);
    let due = tokio::time::Instant::now().into_std() + Duration::from_secs(30);
    let mut cx = Context::from_waker(Waker::noop());
    let (flag, waker) = deadline_waker();
    let mut current = Context::from_waker(&waker);
    let mut poll = |at, cx: &mut Context<'_>| {
        poll_deadline(
            timer.as_mut(),
            at,
            tokio::time::Instant::now().into_std(),
            cx,
        )
    };
    assert!(poll(Some(due), &mut cx).is_pending());
    let before = RESETS.get();
    assert!(poll(Some(due), &mut current).is_pending());
    assert_eq!(RESETS.get(), before, "unchanged target reset");
    advance(31).await;
    assert!(flag.0.swap(false, Ordering::Acquire));
    assert!(poll(Some(due), &mut current).is_ready());
    let later = due + Duration::from_secs(30);
    assert!(poll(Some(later), &mut cx).is_pending());
    assert_eq!(RESETS.get(), before + 1);
    assert!(poll(None, &mut cx).is_pending());
    assert!(poll(Some(later), &mut current).is_pending());
    advance(31).await;
    assert!(flag.0.load(Ordering::Acquire));
}

#[tokio::test(start_paused = true)]
async fn later_deadline_replaces_the_short_sleep_without_a_stale_wake() {
    let (flag, waker) = deadline_waker();
    let mut cx = Context::from_waker(&waker);
    let timer = None;
    tokio::pin!(timer);
    let soon = tokio::time::Instant::now().into_std() + Duration::from_secs(10);
    let later = soon + Duration::from_secs(60);
    let before = RESETS.get();
    for deadline in [soon, later, later] {
        assert!(
            poll_deadline(
                timer.as_mut(),
                Some(deadline),
                tokio::time::Instant::now().into_std(),
                &mut cx,
            )
            .is_pending()
        );
    }
    assert_eq!(
        timer.as_ref().as_pin_ref().unwrap().deadline().into_std(),
        later,
        "stale early sleep"
    );
    assert_eq!(RESETS.get(), before + 1);
    advance(11).await;
    assert!(
        !flag.0.load(Ordering::Acquire),
        "superseded deadline woke owner"
    );
    let earlier = soon + Duration::from_secs(10);
    assert!(
        poll_deadline(
            timer.as_mut(),
            Some(earlier),
            tokio::time::Instant::now().into_std(),
            &mut cx,
        )
        .is_pending()
    );
    assert_eq!(RESETS.get(), before + 2);
    advance(10).await;
    assert!(flag.0.swap(false, Ordering::Acquire));
    assert!(
        poll_deadline(
            timer.as_mut(),
            Some(earlier),
            tokio::time::Instant::now().into_std(),
            &mut cx,
        )
        .is_ready()
    );
    assert!(
        poll_deadline(
            timer.as_mut(),
            Some(later),
            tokio::time::Instant::now().into_std(),
            &mut cx,
        )
        .is_pending()
    );
    assert!(
        poll_deadline(
            timer.as_mut(),
            None,
            tokio::time::Instant::now().into_std(),
            &mut cx,
        )
        .is_pending()
    );
    assert!(timer.is_none());
    advance(60).await;
    assert!(!flag.0.load(Ordering::Acquire));
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn bare_tun_ready_io_yields_to_concurrent_timer() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let budget = MemoryBudget::new(24 << 20);
        let (scope, owner) = crate::control::netstack::capture_scope_with_output(
            1500,
            1,
            64,
            1500,
            TxCaps::NONE,
            &budget,
        )
        .unwrap();
        let (endpoints, joined, mut drivers) =
            crate::tun::tests::start_driven_scopes(vec![(scope.clone(), owner)]).await;
        let gate = Arc::new(AtomicBool::new(true));
        let (fd, mut peer) = pair();
        peer.set_nonblocking(true).unwrap();
        let mut pump = TunPump::from_fd(
            fd,
            1500,
            drivers.pop().unwrap(),
            endpoints,
            scope.scope(),
            gate.clone(),
            &budget,
        )
        .unwrap();
        let feed_stop = Arc::new(AtomicBool::new(false));
        let feed_flag = Arc::clone(&feed_stop);
        let packet = datagram(false, b"coop-ready");
        let feeder = std::thread::spawn(move || {
            while !feed_flag.load(Ordering::Relaxed) {
                match peer.write(&packet) {
                    Ok(_) => {}
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_micros(100));
                    }
                    Err(_) => break,
                }
            }
            peer
        });
        let pump_stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&pump_stop);
        let pump_task = tokio::spawn(async move {
            let timer = None;
            tokio::pin!(timer);
            poll_fn(|cx| {
                poll_turns(cx, |cx| {
                    if stop_flag.load(Ordering::Acquire) {
                        return Poll::Ready(Some(Ok::<_, anyhow::Error>(())));
                    }
                    pump.poll_turn(cx, timer.as_mut()).map(|res| match res {
                        Ok(()) => None,
                        Err(e) => Some(Err(e)),
                    })
                })
            })
            .await
            .unwrap();
            pump
        });
        let started = Instant::now();
        tokio::time::sleep(Duration::from_millis(20)).await;
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(500),
            "ready TUN pump starved concurrent 20ms timer on current_thread runtime: {elapsed:?}"
        );
        pump_stop.store(true, Ordering::Release);
        feed_stop.store(true, Ordering::Release);
        let pump = pump_task.await.unwrap();
        let _peer = feeder.join().unwrap();
        assert!(
            scope.stats().unwrap().rx_packets > 0,
            "pump did not process ready RX packets while timer ran"
        );
        pump.shutdown().await.unwrap();
        joined.run().await.unwrap();
        drop(scope);
        assert_eq!(budget.used(), 0);
    })
    .await
    .expect("bare TUN coop yield test stalled");
}

#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn bare_tun_enobufs_storm_bounds_drops_and_keeps_rx_alive() {
    let _pressure_lock = crate::stats::lock_tun_write_pressure_drops_for_test().await;
    let client: std::net::SocketAddr = "192.0.2.7:41000".parse().unwrap();
    let server: std::net::SocketAddr = "198.51.100.9:53".parse().unwrap();

    // Part 1: Verify ENOBUFS drops do NOT inflate scope tx_packets on BOTH !staged
    // (shared_apps == 0) and staged (shared_apps > 0) write paths, and bound each turn
    // at ENOBUFS_STREAK_LIMIT while arming pressure_retry.
    for staged in [false, true] {
        let budget = MemoryBudget::new(24 << 20);
        let (scope, owner) = crate::control::netstack::capture_scope_with_output(
            1500,
            1,
            64,
            1500,
            TxCaps::NONE,
            &budget,
        )
        .unwrap();
        let (endpoints, joined, mut drivers) =
            crate::tun::tests::start_driven_scopes(vec![(scope.clone(), owner)]).await;
        let gate = Arc::new(AtomicBool::new(true));
        let (fd, _peer) = pair();
        let mut pump = TunPump::from_fd(
            fd,
            1500,
            drivers.pop().unwrap(),
            endpoints,
            scope.scope(),
            gate,
            &budget,
        )
        .unwrap();
        let accepted = if staged {
            let mut syn = [0u8; 128];
            let len = wire::tcp::emit_packet(
                &mut syn,
                client.ip(),
                server.ip(),
                &wire::tcp::Header {
                    src_port: client.port(),
                    dst_port: 443,
                    seq: 1,
                    ack: 0,
                    flags: wire::tcp::SYN,
                    window: u16::MAX,
                    urgent: 0,
                    options: Default::default(),
                },
                [&[][..], &[]],
            )
            .unwrap();
            let now = pump_now::<false>();
            scope.receive(&syn[..len], now);
            let accepted = scope.poll_accept().expect("staged flow must accept SYN");
            Some(accepted)
        } else {
            None
        };
        // staged=true also queues 1 Control SYN-ACK when accept materializes outputs.
        let expected_remaining = if staged { 11 } else { 10 } - u64::from(ENOBUFS_STREAK_LIMIT);
        let before_tx = scope.stats().unwrap().tx_packets;
        let before_drops = crate::stats::tun_write_pressure_drops();
        let sender = scope.datagram_sender(server);
        for _ in 0..10 {
            sender.send_to(b"reply", client).await.unwrap();
        }
        let now = pump_now::<false>();
        let mut first_group = 0;
        let mut pressure_retry = None;
        pump.drivers[0].begin_turn(now);
        let more = write_output_turn::<false>(
            &mut pump.drivers,
            &mut first_group,
            Some(&mut pressure_retry),
            now,
            || true,
            |_, _, _| Err(io::Error::from_raw_os_error(libc::ENOBUFS)),
        )
        .unwrap();
        let mut noop = Context::from_waker(Waker::noop());
        let rescan =
            pump.drivers[0].finish_tun_turn(&mut noop, now, more, pressure_retry.is_some());
        assert!(
            !more && !rescan,
            "outputs_deferred must suppress rescan spin"
        );
        assert_eq!(pressure_retry, Some(now + PRESSURE_RETRY_DELAY));
        assert_eq!(
            crate::stats::tun_write_pressure_drops() - before_drops,
            u64::from(ENOBUFS_STREAK_LIMIT),
            "staged={staged}: expected exact ENOBUFS_STREAK_LIMIT drops"
        );
        assert_eq!(
            scope.stats().unwrap().tx_packets - before_tx,
            expected_remaining,
            "staged={staged}: ENOBUFS drops must be subtracted from tx_packets"
        );
        // Drain remaining queued replies cleanly and verify tx_packets counts only accepted frames.
        let mut sent = 0u64;
        pump.drivers[0].begin_turn(now);
        let _ = write_output_turn::<false>(
            &mut pump.drivers,
            &mut first_group,
            None,
            now,
            || true,
            |_, _, _| {
                sent += 1;
                Ok(())
            },
        )
        .unwrap();
        let _ = pump.drivers[0].finish_tun_turn(&mut noop, now, false, false);
        assert_eq!(sent, expected_remaining);
        assert_eq!(
            scope.stats().unwrap().tx_packets - before_tx,
            sent,
            "staged={staged}: tx_packets must reflect only accepted frames"
        );
        drop(accepted);
        pump.shutdown().await.unwrap();
        joined.run().await.unwrap();
        drop((sender, scope));
        assert_eq!(budget.used(), 0);
    }

    // Part 2: Across a 50ms ENOBUFS storm on TunPump<false>, drops stay bounded
    // (<= 50 * ENOBUFS_STREAK_LIMIT), backoff parks Poll::Pending without busy-spinning,
    // and RX packets continue draining immediately during every TX backoff window.
    let budget = MemoryBudget::new(24 << 20);
    let (scope, owner) = crate::control::netstack::capture_scope_with_output(
        1500,
        1,
        64,
        1500,
        TxCaps::NONE,
        &budget,
    )
    .unwrap();
    let (endpoints, joined, mut drivers) =
        crate::tun::tests::start_driven_scopes(vec![(scope.clone(), owner)]).await;
    let gate = Arc::new(AtomicBool::new(true));
    let (fd, mut peer) = pair();
    let mut pump = TunPump::from_fd(
        fd,
        1500,
        drivers.pop().unwrap(),
        endpoints,
        scope.scope(),
        gate,
        &budget,
    )
    .unwrap();
    let sender = scope.datagram_sender(server);
    let rx_packet = datagram(false, b"rx-during-enobufs");
    let before_drops = crate::stats::tun_write_pressure_drops();
    let before_tx = scope.stats().unwrap().tx_packets;
    let before_rx = scope.stats().unwrap().rx_packets;
    let timer = None;
    tokio::pin!(timer);
    let (flag, waker) = deadline_waker();
    let mut cx = Context::from_waker(&waker);
    // Keep 1 un-dropped packet queued behind each ENOBUFS streak so backoff always
    // faces pending TX work while 200 dropped frames contribute 0 to tx_packets.
    sender.send_to(b"backlog", client).await.unwrap();
    for step in 0..50u64 {
        for _ in 0..ENOBUFS_STREAK_LIMIT {
            sender.send_to(b"storm", client).await.unwrap();
        }
        let now = pump_now::<false>();
        pump.drivers[0].begin_turn(now);
        let more = write_output_turn::<false>(
            &mut pump.drivers,
            &mut pump.first_group,
            Some(&mut pump.pressure_retry),
            now,
            || true,
            |_, _, _| Err(io::Error::from_raw_os_error(libc::ENOBUFS)),
        )
        .unwrap();
        assert!(!more && pump.pressure_retry == Some(now + PRESSURE_RETRY_DELAY));
        assert!(!pump.drivers[0].finish_tun_turn(&mut cx, now, false, true));

        // While TX is backed off on ENOBUFS, RX must still drain immediately.
        let expected_rx = before_rx + step + 1;
        peer.write_all(&rx_packet).unwrap();
        poll_fn(|cx| {
            let _ = pump.poll_turn(cx, timer.as_mut());
            if scope.stats().unwrap().rx_packets >= expected_rx {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
        assert!(
            pump.pressure_retry.is_some(),
            "RX drain must not clear active ENOBUFS TX backoff early"
        );
        // With RX quiet and outbound packets still queued behind pressure_retry,
        // poll_turn must park Pending (not spin Ready) and wake only when backoff expires.
        flag.0.store(false, Ordering::Release);
        assert!(
            pump.poll_turn(&mut cx, timer.as_mut()).is_pending(),
            "backed-off pump spun Ready instead of parking during ENOBUFS backoff"
        );
        tokio::time::advance(PRESSURE_RETRY_DELAY).await;
        tokio::task::yield_now().await;
        assert!(
            flag.0.load(Ordering::Acquire),
            "pressure_retry timer failed to wake pump after 1ms backoff"
        );
        pump.pressure_retry = None;
    }
    assert_eq!(
        crate::stats::tun_write_pressure_drops() - before_drops,
        50 * u64::from(ENOBUFS_STREAK_LIMIT)
    );
    assert_eq!(scope.stats().unwrap().rx_packets - before_rx, 50);
    assert_eq!(
        scope.stats().unwrap().tx_packets - before_tx,
        1,
        "200 ENOBUFS drops must contribute 0 to tx_packets (only the 1 queued frame counts)"
    );
    pump.shutdown().await.unwrap();
    joined.run().await.unwrap();
    drop((sender, scope));
    assert_eq!(budget.used(), 0);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn enobufs_streak_without_pressure_retry_yields_more_instead_of_stalling() {
    let _pressure_lock = crate::stats::lock_tun_write_pressure_drops_for_test().await;
    let client: std::net::SocketAddr = "192.0.2.7:41001".parse().unwrap();
    let server: std::net::SocketAddr = "198.51.100.9:53".parse().unwrap();
    let budget = MemoryBudget::new(24 << 20);
    let (scope, owner) = crate::control::netstack::capture_scope_with_output(
        1500,
        1,
        64,
        1500,
        TxCaps::NONE,
        &budget,
    )
    .unwrap();
    let (endpoints, joined, mut drivers) =
        crate::tun::tests::start_driven_scopes(vec![(scope.clone(), owner)]).await;
    let sender = scope.datagram_sender(server);
    let queued = usize::from(ENOBUFS_STREAK_LIMIT) + 3;
    for _ in 0..queued {
        sender.send_to(b"mq-packet", client).await.unwrap();
    }
    let before_drops = crate::stats::tun_write_pressure_drops();
    let now = Instant::now();
    let mut first_group = 0;
    drivers[0].begin_turn(now);
    let more = write_output_turn::<true>(
        &mut drivers,
        &mut first_group,
        None,
        now,
        || true,
        |_, _, _| Err(io::Error::from_raw_os_error(libc::ENOBUFS)),
    )
    .unwrap();
    assert!(
        more,
        "ENOBUFS_STREAK_LIMIT with pressure_retry == None must return Ok(true) to yield cooperatively instead of stalling queued MQ TUN output"
    );
    assert_eq!(
        crate::stats::tun_write_pressure_drops() - before_drops,
        u64::from(ENOBUFS_STREAK_LIMIT)
    );
    let mut noop = Context::from_waker(Waker::noop());
    let _ = drivers[0].finish_tun_turn(&mut noop, now, more, false);

    // Remaining queued packets must drain cleanly on the next turn.
    let mut delivered = 0usize;
    drivers[0].begin_turn(now);
    let _ = write_output_turn::<true>(
        &mut drivers,
        &mut first_group,
        None,
        now,
        || true,
        |_, _, _| {
            delivered += 1;
            Ok(())
        },
    )
    .unwrap();
    let _ = drivers[0].finish_tun_turn(&mut noop, now, false, false);
    assert_eq!(delivered, queued - usize::from(ENOBUFS_STREAK_LIMIT));
    drop(sender);
    endpoints.close();
    {
        let shutdown = endpoints.shutdown();
        tokio::pin!(shutdown);
        poll_fn(|cx| {
            if service_turn(&mut drivers, cx, Instant::now(), |_, _| Ok(false)).unwrap() {
                cx.waker().wake_by_ref();
            }
            shutdown.as_mut().poll(cx)
        })
        .await
        .unwrap();
    }
    joined.run().await.unwrap();
    drop((endpoints, drivers, scope));
    assert_eq!(budget.used(), 0);
}
