use super::*;
use honk_netstack::TxCaps;
use honk_quota::MemoryBudget;
use nix::sys::socket::{AddressFamily, SockFlag, SockType, socketpair};
use std::io::Read;
use std::os::unix::net::UnixStream;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::task::{Wake, Waker};
use std::{future::poll_fn, os::fd::OwnedFd, time::Duration};

#[cfg(feature = "embedded")]
mod bare_replies;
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
struct OutputFixture {
    budget: Arc<MemoryBudget>,
    scope: crate::control::netstack::PacketScope,
    drivers: Vec<PacketDriver>,
    endpoints: PacketEndpoints,
    joined: crate::control::packet_endpoint::PacketEndpointOwner,
}

#[cfg(target_os = "linux")]
impl OutputFixture {
    async fn start() -> Self {
        let budget = MemoryBudget::new(24 << 20);
        let (scope, owner) = crate::control::netstack::capture_scope_with_output(
            1500,
            1,
            64,
            1500,
            TxCaps::NONE,
            honk_netstack::CongestionControl::Cubic,
            &budget,
        )
        .unwrap();
        let (endpoints, joined, mut drivers) =
            crate::tun::tests::start_driven_scopes(vec![(scope.clone(), owner)]).await;
        for driver in &mut drivers {
            driver.prepare_tun_output().unwrap();
        }
        Self {
            budget,
            scope,
            drivers,
            endpoints,
            joined,
        }
    }

    async fn finish(self) {
        let mut drivers = self.drivers;
        self.endpoints.close();
        let mut joined = std::pin::pin!(self.joined.run());
        poll_fn(|cx| {
            drivers[0].service_closing(cx, Instant::now());
            joined.as_mut().poll(cx)
        })
        .await
        .unwrap();
        drop((drivers, self.scope, self.endpoints));
        assert_eq!(self.budget.used(), 0);
    }
}

#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn bare_tun_enobufs_storm_bounds_drops_and_keeps_rx_alive() {
    let _pressure_lock = crate::stats::lock_tun_write_pressure_drops_for_test().await;
    let client: std::net::SocketAddr = "192.0.2.7:41000".parse().unwrap();
    let server: std::net::SocketAddr = "198.51.100.9:53".parse().unwrap();

    // Part 1: Verify ENOBUFS drops do NOT inflate scope tx_packets on BOTH !staged
    // and staged write paths, and bound each turn at ENOBUFS_STREAK_LIMIT while arming pressure_retry.
    for staged in [false, true] {
        let mut f = OutputFixture::start().await;
        let accepted = staged.then(|| {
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
            f.scope
                .receive(&syn[..len], tokio::time::Instant::now().into_std());
            f.scope.poll_accept().expect("staged flow must accept SYN")
        });
        let expected_remaining = if staged { 11 } else { 10 } - u64::from(ENOBUFS_STREAK_LIMIT);
        let before_tx = f.scope.stats().unwrap().tx_packets;
        let before_drops = crate::stats::tun_write_pressure_drops();
        let sender = f.scope.datagram_sender(server);
        for _ in 0..10 {
            sender.send_to(b"reply", client).await.unwrap();
        }
        let now = Instant::now();
        let mut first_group = 0;
        let mut pressure_retry = None;
        let mut pressure_streak = 0;
        f.drivers[0].begin_turn(now);
        let more = write_output_turn::<false>(
            &mut f.drivers,
            &mut first_group,
            Some((&mut pressure_retry, &mut pressure_streak)),
            now,
            || true,
            |_, _, _| Err(io::Error::from_raw_os_error(libc::ENOBUFS)),
        )
        .unwrap();
        let mut noop = Context::from_waker(Waker::noop());
        assert!(
            !more && !f.drivers[0].finish_tun_turn(&mut noop, now, more, pressure_retry.is_some()),
            "outputs_deferred must suppress rescan spin"
        );
        assert!(
            (now + PRESSURE_RETRY_DELAY..=Instant::now() + PRESSURE_RETRY_DELAY)
                .contains(&pressure_retry.unwrap())
        );
        assert_eq!(
            crate::stats::tun_write_pressure_drops() - before_drops,
            u64::from(ENOBUFS_STREAK_LIMIT),
            "staged={staged}: expected exact ENOBUFS_STREAK_LIMIT drops"
        );
        assert_eq!(
            f.scope.stats().unwrap().tx_packets - before_tx,
            expected_remaining,
            "staged={staged}: ENOBUFS drops must be subtracted from tx_packets"
        );
        let mut sent = 0u64;
        f.drivers[0].begin_turn(now);
        let _ = write_output_turn::<false>(
            &mut f.drivers,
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
        let _ = f.drivers[0].finish_tun_turn(&mut noop, now, false, false);
        assert_eq!(sent, expected_remaining);
        assert_eq!(
            f.scope.stats().unwrap().tx_packets - before_tx,
            sent,
            "staged={staged}: tx_packets must reflect only accepted frames"
        );
        drop((accepted, sender));
        f.finish().await;
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn enobufs_streak_without_pressure_retry_yields_more_instead_of_stalling() {
    let _pressure_lock = crate::stats::lock_tun_write_pressure_drops_for_test().await;
    let client: std::net::SocketAddr = "192.0.2.7:41001".parse().unwrap();
    let server: std::net::SocketAddr = "198.51.100.9:53".parse().unwrap();
    let mut f = OutputFixture::start().await;
    let sender = f.scope.datagram_sender(server);
    let queued = usize::from(ENOBUFS_STREAK_LIMIT) + 3;
    for _ in 0..queued {
        sender.send_to(b"mq-packet", client).await.unwrap();
    }
    let before_drops = crate::stats::tun_write_pressure_drops();
    let now = Instant::now();
    let mut first_group = 0;
    f.drivers[0].begin_turn(now);
    let more = write_output_turn::<true>(
        &mut f.drivers,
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
    let _ = f.drivers[0].finish_tun_turn(&mut noop, now, more, false);

    let mut delivered = 0usize;
    f.drivers[0].begin_turn(now);
    let _ = write_output_turn::<true>(
        &mut f.drivers,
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
    let _ = f.drivers[0].finish_tun_turn(&mut noop, now, false, false);
    assert_eq!(delivered, queued - usize::from(ENOBUFS_STREAK_LIMIT));
    drop(sender);
    f.finish().await;
}
