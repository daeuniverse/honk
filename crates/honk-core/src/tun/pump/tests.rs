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
    let due = Instant::now() + Duration::from_secs(30);
    let mut cx = Context::from_waker(Waker::noop());
    let (flag, waker) = deadline_waker();
    let mut current = Context::from_waker(&waker);
    let mut poll = |at, cx: &mut Context<'_>| poll_deadline(timer.as_mut(), at, cx);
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
    let soon = Instant::now() + Duration::from_secs(10);
    let later = soon + Duration::from_secs(60);
    let before = RESETS.get();
    for deadline in [soon, later, later] {
        assert!(poll_deadline(timer.as_mut(), Some(deadline), &mut cx).is_pending());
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
    assert!(poll_deadline(timer.as_mut(), Some(earlier), &mut cx).is_pending());
    assert_eq!(RESETS.get(), before + 2);
    advance(10).await;
    assert!(flag.0.swap(false, Ordering::Acquire));
    assert!(poll_deadline(timer.as_mut(), Some(earlier), &mut cx).is_ready());
    assert!(poll_deadline(timer.as_mut(), Some(later), &mut cx).is_pending());
    assert!(poll_deadline(timer.as_mut(), None, &mut cx).is_pending());
    assert!(timer.is_none());
    advance(60).await;
    assert!(!flag.0.load(Ordering::Acquire));
}
