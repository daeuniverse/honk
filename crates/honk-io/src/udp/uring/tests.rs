use super::*;
use crate::udp::BackendKind;
use honk_quota::{MemoryBudget, reserve_with_cap};
use std::sync::Arc;
use std::{
    net::UdpSocket,
    time::{Duration, Instant},
};

#[path = "../../../tests/support/mod.rs"]
mod support;

type Ring = UdpRing<Arc<UdpSocket>, Box<[u8]>>;

fn open(b: &Arc<MemoryBudget>, n: usize, p: usize) -> Option<Ring> {
    match Ring::new(|bytes| reserve_with_cap(b, None, bytes), n, p, 2048) {
        Ok(r) => Some(r),
        Err(e) if support::host_unavailable(&e) => {
            eprintln!("SKIPPED_HOST_UNAVAILABLE: {e}");
            assert_eq!(b.used(), 0);
            None
        }
        Err(e) => panic!("unexpected ring setup failure: {e}"),
    }
}

fn next(r: &mut Ring) -> RingEvent {
    let end = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(e) = r.next_event() {
            return e;
        }
        r.drive(true).unwrap();
        assert!(Instant::now() < end, "missing target completion");
        std::thread::yield_now();
    }
}

#[test]
fn invalid_or_unfunded_ring_setup_is_not_host_unavailable() {
    for errno in [libc::EINVAL, libc::ENOMEM] {
        assert!(
            !support::host_unavailable(&io::Error::from_raw_os_error(errno)),
            "unexpected skip for errno {errno}"
        );
    }
    for errno in [libc::EPERM, libc::EACCES, libc::ENOSYS, libc::EOPNOTSUPP] {
        assert!(support::host_unavailable(&io::Error::from_raw_os_error(
            errno
        )));
    }
}

#[test]
fn retiring_before_or_after_tx_completion_requires_collecting_the_send() {
    let budget = MemoryBudget::new(2 << 20);
    let Some(mut r) = open(&budget, 1, 2) else {
        return;
    };
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    for retire_first in [true, false] {
        let h = r.register(0, socket.clone(), false).unwrap();
        let mut q = VecDeque::from([Box::from(*b"tx") as Box<[u8]>]);
        r.send(
            h,
            UdpTxMeta::new(peer.local_addr().unwrap().into()),
            &mut q,
            1,
        )
        .unwrap();
        if !retire_first {
            assert!(matches!(next(&mut r), RingEvent::Ready(done) if done == h));
            assert!(r.send_drained(h));
        }
        r.retire(h);
        while !r.slot(h).unwrap().rx.drained() || !r.send_drained(h) {
            assert!(matches!(next(&mut r), RingEvent::Ready(done) if done == h));
        }
        assert!(r.retained(h));
        match r.take_send(h, &mut q).unwrap() {
            Err(e) if retire_first => assert_eq!(e.raw_os_error(), Some(libc::ECANCELED)),
            result => assert_eq!(result.unwrap(), 1),
        }
        assert_eq!(q.pop_front().unwrap().as_ref(), b"tx");
        assert!(!r.retained(h));
        assert!(r.send_drained(h));
    }
    drop(r);
    assert_eq!(budget.used(), 0);
}

#[test]
fn unfunded_ring_does_not_consume_any_credit() {
    let b = MemoryBudget::new(1024);
    assert!(
        matches!(Ring::new(|n| reserve_with_cap(&b, None, n),4,4,2048),Err(e) if e.kind()==io::ErrorKind::OutOfMemory)
    );
    assert_eq!(b.used(), 0);
}

#[test]
fn required_bytes_matches_initial_reservations_and_rejects_invalid_params() {
    for (slots, buffers, capacity) in [
        (0, 8, 2048),
        (257, 8, 2048),
        (4, 0, 2048),
        (4, 3, 2048),
        (4, 512, 2048),
        (4, 8, 0),
        (4, 8, 65537),
    ] {
        assert_eq!(
            Ring::required_bytes(slots, buffers, capacity)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    for (slots, buffers, capacity) in [(1, 8, 2048), (16, 16, 4096), (64, 64, 2048)] {
        let expected = Ring::required_bytes(slots, buffers, capacity).unwrap();
        let budget = MemoryBudget::new(expected);
        let reserved = std::cell::RefCell::new(Vec::new());
        match Ring::new(
            |bytes| {
                reserved.borrow_mut().push(bytes);
                reserve_with_cap(&budget, None, bytes)
            },
            slots,
            buffers,
            capacity,
        ) {
            Ok(ring) => {
                let calls = reserved.into_inner();
                assert_eq!(calls.len(), 3);
                assert_eq!(calls.iter().sum::<usize>(), expected);
                drop(ring);
            }
            Err(e) if support::host_unavailable(&e) => {
                eprintln!("SKIPPED_HOST_UNAVAILABLE: {e}");
                let calls = reserved.into_inner();
                assert_eq!(calls.len(), 2);
                assert_eq!(
                    calls.iter().sum::<usize>() + Pool::required_bytes(buffers, capacity),
                    expected
                );
            }
            Err(e) => panic!("unexpected ring setup failure: {e}"),
        }
        assert_eq!(budget.used(), 0);
    }
}

#[test]
fn two_socket_batch_preserves_family_packet_info_ecn_gro_and_empty_payload() {
    let b = MemoryBudget::new(4 << 20);
    let Some(mut r) = open(&b, 2, 8) else { return };
    let sockets = [
        Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap()),
        Arc::new(UdpSocket::bind("[::1]:0").unwrap()),
    ];
    let mut handles = vec![];
    for (i, s) in sockets.iter().enumerate() {
        BackendKind::Epoll.enable_gro(s).unwrap();
        BackendKind::Epoll.enable_packet_info(s).unwrap();
        handles.push(r.register(i, s.clone(), true).unwrap());
    }
    let before = r.state().k.successful_enters;
    let mut queues = std::array::from_fn::<_, 2, _>(|i| {
        VecDeque::from([
            vec![i as u8; 64].into_boxed_slice(),
            vec![3; 64].into_boxed_slice(),
            vec![7; 23].into_boxed_slice(),
            Box::default(),
        ])
    });
    for i in 0..2 {
        let addr = sockets[i].local_addr().unwrap();
        let mut meta = UdpTxMeta::new(addr.into());
        meta.ecn = Some(i as u8 + 1);
        meta.local_ip = Some(addr.ip());
        assert_eq!(
            r.send(handles[i], meta, &mut queues[i], 4).unwrap(),
            (3, 151)
        );
    }
    r.drive(false).unwrap();
    assert_eq!(
        r.state().k.successful_enters - before,
        1,
        "one enter submits both sockets"
    );
    let mut tx = [0; 2];
    let mut rx = [0; 2];
    while tx != [4, 4] || rx != [4, 4] {
        match next(&mut r) {
            RingEvent::Received(h, buf, m) => {
                let i = h.slot as usize;
                let addr = sockets[i].local_addr().unwrap();
                assert_eq!(m.peer, addr);
                assert_eq!(m.local_ip, Some(addr.ip()));
                assert!(m.ifindex > 0);
                assert_eq!(buf.invalid, None);
                if rx[i] == 0 {
                    assert_eq!(m.ecn, Some(i as u8 + 1));
                    assert_eq!(buf.gro_stride().unwrap().get(), 64);
                    let mut parts = buf.segments();
                    assert_eq!(parts.next().unwrap(), [i as u8; 64]);
                    assert_eq!(parts.next().unwrap(), [3; 64]);
                    assert_eq!(parts.next().unwrap(), [7; 23]);
                    assert!(parts.next().is_none());
                    rx[i] += 3;
                } else {
                    assert_eq!(buf.segments().collect::<Vec<_>>(), [&[] as &[u8]]);
                    rx[i] += 1;
                }
                r.recycle(buf);
            }
            RingEvent::Ready(h) => {
                let i = h.slot as usize;
                if let Some(res) = r.take_send(h, &mut queues[i]) {
                    let n = res.unwrap();
                    queues[i].drain(..n);
                    tx[i] += n;
                    if tx[i] == 3 {
                        let addr = sockets[i].local_addr().unwrap();
                        r.send(h, UdpTxMeta::new(addr.into()), &mut queues[i], 1)
                            .unwrap();
                        r.drive(false).unwrap();
                    }
                }
            }
            RingEvent::ReceiveError(_, e) => panic!("unexpected receive: {e}"),
        }
    }
    for h in handles {
        r.retire(h);
    }
    drop(r);
    assert_eq!(b.used(), 0);
    println!(
        "HOST_URING_LOOPBACK_EXECUTED dual-stack metadata, GSO/GRO, empty datagram, terminal refund"
    );
}

#[test]
fn reused_provided_buffer_rejects_truncated_peer_metadata() {
    let budget = MemoryBudget::new(2 << 20);
    let Some(mut r) = open(&budget, 2, 1) else {
        return;
    };
    let receiver = |r: &mut Ring, index| {
        let s = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
        let addr = s.local_addr().unwrap();
        (r.register(index, s, true).unwrap(), addr)
    };
    let a = receiver(&mut r, 0);
    let b = receiver(&mut r, 1);
    r.drive(false).unwrap();
    for ((h, addr), data) in [(a, &b"ok"[..]), (b, &[0; 2049][..])] {
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.send_to(data, addr).unwrap();
        loop {
            match next(&mut r) {
                RingEvent::Received(owner, cell, meta) => {
                    assert_eq!(owner, h);
                    if h == a.0 {
                        assert_eq!(cell.peer(), peer.local_addr().unwrap());
                        assert_eq!(cell.segments().next(), Some(data));
                    } else {
                        assert_eq!(cell.invalid, Some("truncated_udp_datagram"));
                        assert_eq!(cell.peer(), UdpRxMeta::default().peer);
                        assert_eq!(meta, UdpRxMeta::default());
                        assert!(cell.segments().next().is_none());
                    }
                    r.recycle(cell);
                    break;
                }
                RingEvent::Ready(_) => (),
                RingEvent::ReceiveError(_, e) => panic!("unexpected RX: {e}"),
            }
        }
    }
}

#[test]
fn epoll_blocked_issuer_wakes_on_async_reply_after_empty_cq() {
    use rustix::event::epoll;
    use std::{fs, thread};

    thread::spawn(|| {
        let budget = MemoryBudget::new(2 << 20);
        let Some(mut ring) = open(&budget, 2, 4) else {
            return;
        };
        let ep = epoll::create(epoll::CreateFlags::CLOEXEC).unwrap();
        epoll::add(
            &ep,
            &ring,
            epoll::EventData::new_u64(1),
            epoll::EventFlags::IN,
        )
        .unwrap();
        let fd = ep.as_raw_fd();
        let wait = |millis| {
            let deadline = Instant::now() + Duration::from_millis(millis);
            loop {
                let mut ev = libc::epoll_event { events: 0, u64: 0 };
                let left = deadline.saturating_duration_since(Instant::now());
                let timeout = left.as_nanos().div_ceil(1_000_000) as i32;
                // SAFETY: ep owns fd; one writable event and no signal mask are supplied.
                let n = unsafe { libc::epoll_pwait(fd, &mut ev, 1, timeout, std::ptr::null()) };
                if n < 0 {
                    let error = io::Error::last_os_error();
                    assert_eq!(
                        error.kind(),
                        io::ErrorKind::Interrupted,
                        "epoll_pwait: {error}"
                    );
                    if Instant::now() < deadline {
                        continue;
                    }
                    return false;
                }
                if n != 0 {
                    let (flags, token) = (ev.events, ev.u64);
                    assert_eq!((flags, token), (libc::EPOLLIN as u32, 1));
                }
                return n != 0;
            }
        };
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let target = peer.local_addr().unwrap();
        let tid = rustix::thread::gettid().as_raw_nonzero();
        for slot in 0..2 {
            let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
            let addr = sock.local_addr().unwrap();
            let h = ring.register(slot, sock, false).unwrap();
            let mut q = VecDeque::from([Box::from([slot as u8]) as Box<[u8]>]);
            assert_eq!(
                ring.send(h, UdpTxMeta::new(target.into()), &mut q, 1)
                    .unwrap(),
                (1, 1)
            );
            ring.drive(false).unwrap();
            assert!(matches!(next(&mut ring), RingEvent::Ready(done) if done == h));
            assert_eq!(ring.take_send(h, &mut q).unwrap().unwrap(), 1);
            let mut req = [0; 1];
            assert_eq!(peer.recv_from(&mut req).unwrap(), (1, addr));
            assert_eq!(req, [slot as u8]);
            let nonce = format!("reply:{tid}:{addr}");
            let event = if slot == 0 {
                peer.send_to(nonce.as_bytes(), addr).unwrap();
                next(&mut ring)
            } else {
                assert!(
                    !ring.state().k.ready() && !wait(0),
                    "stale CQ or epoll readiness"
                );
                let enters = ring.state().k.successful_enters;
                thread::scope(|scope| {
                    let sender = scope.spawn(|| {
                        let task = format!("/proc/self/task/{tid}");
                        let prefix = format!("{} {fd:#x} ", libc::SYS_epoll_pwait);
                        let until = Instant::now() + Duration::from_secs(1);
                        loop {
                            if fs::read_to_string(format!("{task}/syscall"))
                                .unwrap()
                                .starts_with(&prefix)
                                && fs::read_to_string(format!("{task}/wchan")).unwrap().trim()
                                    == "ep_poll"
                            {
                                break;
                            }
                            assert!(
                                Instant::now() < until,
                                "issuer never blocked on the watched epoll FD"
                            );
                            thread::yield_now();
                        }
                        assert_eq!(peer.send_to(nonce.as_bytes(), addr).unwrap(), nonce.len());
                        println!("HOST_URING_BLOCKED_PEER_SENT {tid} {addr} {nonce}");
                    });
                    let woke = wait(2000);
                    sender.join().unwrap();
                    assert!(woke, "ring_fd EPOLLIN timed out after peer sent nonce");
                });
                assert!(ring.drive(true).unwrap());
                assert_eq!(
                    ring.state().k.successful_enters,
                    enters,
                    "visible RX CQE re-entered the kernel"
                );
                ring.next_event().expect("the waking turn must deliver RX")
            };
            let RingEvent::Received(owner, b, m) = event else {
                panic!("missing RX completion")
            };
            assert_eq!((owner, m.peer, b.invalid), (h, target, None));
            assert_eq!(b.segments().collect::<Vec<_>>(), [nonce.as_bytes()]);
            ring.recycle(b);
        }
        drop(ring);
        assert_eq!(budget.used(), 0);
        println!("HOST_URING_EPOLL_BLOCKED_WAKE_EXECUTED");
    })
    .join()
    .unwrap();
}

#[test]
fn only_transient_receive_errors_rearm_multishot() {
    for errno in [libc::ENOBUFS, libc::EAGAIN, libc::EINTR] {
        assert!(transient_rx_error(-errno), "transient RX errno {errno}");
    }
    for result in [
        -libc::EBADF,
        -libc::ECONNRESET,
        -libc::EINVAL,
        0,
        1,
        libc::EAGAIN,
        i32::MIN,
    ] {
        assert!(
            !transient_rx_error(result),
            "unexpected RX retry for {result}"
        );
    }
}

#[test]
fn selected_cells_gate_rearm_and_socket_generation_reuse() {
    let b = MemoryBudget::new(2 << 20);
    let Some(mut r) = open(&b, 1, 2) else { return };
    let s = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let h = r.register(0, s.clone(), false).unwrap();
    r.drive(false).unwrap();
    for n in 0..3 {
        peer.send_to(&[n], s.local_addr().unwrap()).unwrap();
    }
    let mut held = Vec::new();
    while held.len() != 2 || r.state().starved.is_empty() {
        match next(&mut r) {
            RingEvent::Received(_, cell, _) => {
                assert_eq!(cell.segments().next().unwrap(), [held.len() as u8]);
                held.push(cell)
            }
            RingEvent::Ready(_) => (),
            RingEvent::ReceiveError(_, e) => panic!("{e}"),
        }
    }
    assert!(!r.drive(false).unwrap());
    r.recycle(held.pop().unwrap());
    r.drive(false).unwrap();
    loop {
        if let RingEvent::Received(_, cell, _) = next(&mut r) {
            assert_eq!(cell.segments().next().unwrap(), [2]);
            r.recycle(cell);
            break;
        }
    }
    r.retire(h);
    assert!(r.register(0, s.clone(), false).is_err());
    while r.retained(h) {
        let _ = next(&mut r);
    }
    let h2 = r.register(0, s, false).unwrap();
    assert_ne!(h, h2);
    assert!(!r.retained(h));
    drop(r);
    assert!(b.used() > 0);
    drop(held);
    assert_eq!(b.used(), 0);
}

#[test]
fn rejected_segmentation_retries_only_unsubmitted_datagrams() {
    let b = MemoryBudget::new(2 << 20);
    let Some(mut r) = open(&b, 1, 4) else { return };
    let s = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
    super::super::sys::set(&s, libc::SOL_SOCKET, libc::SO_NO_CHECK, 1).unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_nonblocking(true).unwrap();
    let dest = peer.local_addr().unwrap();
    let h = r.register(0, s, false).unwrap();
    let mut q = VecDeque::from([
        Box::from(*b"one") as Box<[u8]>,
        Box::from(*b"two"),
        Box::from(*b"x"),
    ]);
    let mut sent = 0;
    while !q.is_empty() {
        r.send(h, UdpTxMeta::new(dest.into()), &mut q, 3).unwrap();
        r.drive(false).unwrap();
        loop {
            if let RingEvent::Ready(_) = next(&mut r)
                && let Some(res) = r.take_send(h, &mut q)
            {
                let n = res.unwrap();
                assert_eq!(n, 1);
                q.drain(..n);
                sent += 1;
                break;
            }
        }
    }
    assert_eq!(sent, 3);
    let mut buf = [0; 8];
    for expect in [b"one".as_slice(), b"two", b"x"] {
        let n = peer.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], expect);
    }
    assert_eq!(
        peer.recv(&mut buf).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    drop(r);
    assert_eq!(b.used(), 0);
}

#[test]
fn transient_enter_preserves_staged_sqes_and_blocking_errors() {
    for errno in [rustix::io::Errno::AGAIN, rustix::io::Errno::BUSY] {
        let budget = MemoryBudget::new(2 << 20);
        let Some(mut r) = open(&budget, 2, 4) else {
            return;
        };
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
        let address = socket.local_addr().unwrap();
        let h = r.register(0, socket, false).unwrap();
        let mut q = VecDeque::from([Box::from(*b"staged") as Box<[u8]>]);
        assert_eq!(
            r.send(h, UdpTxMeta::new(address.into()), &mut q, 1)
                .unwrap(),
            (1, 6)
        );
        assert_eq!(r.state().k.pending(), 2);
        assert!(!r.state().k.ready());
        r.state().k.enter_errors.push_back(errno);
        assert_eq!(
            r.drive(false).unwrap_err().raw_os_error(),
            Some(errno.raw_os_error())
        );
        r.state().k.enter_errors.push_back(errno);
        assert!(matches!(r.wait_event(), Err(e) if e.raw_os_error() == Some(errno.raw_os_error())));
        assert_eq!(r.state().k.pending(), 2);
        r.drive(false).unwrap();
        let until = Instant::now() + Duration::from_secs(3);
        while !r.state().k.ready() {
            assert!(Instant::now() < until);
            std::thread::yield_now();
        }
        let other = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
        r.register(1, other, false).unwrap();
        r.state().k.enter_errors.push_back(errno);
        assert!(
            r.drive(false).unwrap(),
            "visible completion must be harvested"
        );
        assert_eq!(r.state().k.pending(), 1);
        let (mut sent, mut received) = (false, false);
        while !sent || !received {
            match next(&mut r) {
                RingEvent::Ready(owner) => {
                    if let Some(result) = r.take_send(owner, &mut q) {
                        assert_eq!((owner, result.unwrap()), (h, 1));
                        assert!(!sent);
                        sent = true;
                    }
                }
                RingEvent::Received(owner, b, _) => {
                    assert_eq!(owner, h);
                    assert!(b.segments().eq([b"staged".as_slice()]));
                    assert!(!received);
                    received = true;
                    r.recycle(b);
                }
                RingEvent::ReceiveError(_, e) => panic!("unexpected RX: {e}"),
            }
        }
        r.drive(false).unwrap();
        assert_eq!(r.state().k.pending(), 0);
    }
}

#[test]
fn tx_only_cancel_keeps_rx_and_never_replays_a_rejected_gso_send() {
    fn raw(r: &mut Ring) -> Cqe {
        let end = Instant::now() + Duration::from_secs(3);
        loop {
            r.drive(true).unwrap();
            if let Some(c) = r.state().k.pop() {
                return c;
            }
            assert!(Instant::now() < end, "missing kernel completion");
            std::thread::yield_now();
        }
    }

    for receipt_first in [true, false] {
        let budget = MemoryBudget::new(2 << 20);
        let Some(mut r) = open(&budget, 1, 4) else {
            return;
        };
        let s = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
        let addr = s.local_addr().unwrap();
        super::super::sys::set(&s, libc::SOL_SOCKET, libc::SO_NO_CHECK, 1).unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dest = peer.local_addr().unwrap();
        let meta = || UdpTxMeta::new(dest.into());
        let h = r.register(0, s, false).unwrap();
        let mut q = VecDeque::from([Box::from(*b"one") as Box<[u8]>, Box::from(*b"two")]);
        assert_eq!(r.send(h, meta(), &mut q, 2).unwrap(), (2, 6));
        // Hold the actual rejected target until its real cancellation receipt is also available.
        let target = raw(&mut r);
        assert_eq!(target.id, h.id(TX));
        assert!(matches!(
            -target.result,
            libc::EINVAL | libc::EIO | libc::ENOPROTOOPT | libc::EMSGSIZE
        ));
        r.cancel_send(h);
        r.cancel_send(h);
        assert_eq!(r.state().k.pending(), 1);
        let receipt = raw(&mut r);
        assert_eq!(receipt.id, h.id(TX | CANCEL));
        let order = if receipt_first {
            [receipt, target]
        } else {
            [target, receipt]
        };
        for (i, c) in order.into_iter().enumerate() {
            r.state().complete(c);
            if !c.receipt() {
                let error = r.take_send(h, &mut q).unwrap().unwrap_err();
                assert_eq!(error.raw_os_error(), Some(-target.result));
                if i == 0 {
                    assert_eq!(
                        r.send(h, meta(), &mut q, 1).unwrap_err().kind(),
                        io::ErrorKind::WouldBlock
                    );
                }
            }
            assert_eq!(r.send_drained(h), i == 1);
        }
        assert_eq!(
            r.state().k.pending(),
            0,
            "cancelled GSO staged a plain send"
        );
        peer.send_to(b"rx", addr).unwrap();
        let RingEvent::Received(owner, cell, _) = next(&mut r) else {
            panic!("RX cancelled")
        };
        assert_eq!(owner, h);
        assert_eq!(cell.segments().next(), Some(&b"rx"[..]));
        r.recycle(cell);
        assert_eq!(r.send(h, meta(), &mut q, 1).unwrap(), (1, 3));
        assert!(matches!(next(&mut r), RingEvent::Ready(owner) if owner == h));
        assert_eq!(r.take_send(h, &mut q).unwrap().unwrap(), 1);
        drop(r);
        assert_eq!(budget.used(), 0);
    }
}

#[test]
fn shutdown_retries_transient_enter_with_a_finite_no_progress_limit() {
    for errno in [rustix::io::Errno::AGAIN, rustix::io::Errno::BUSY] {
        for failures in [8, 9] {
            let budget = MemoryBudget::new(2 << 20);
            let Some(mut r) = open(&budget, 1, 2) else {
                return;
            };
            let s = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
            r.register(0, s, false).unwrap();
            r.state()
                .k
                .enter_errors
                .extend(std::iter::repeat_n(errno, failures));
            if failures == 9 {
                assert_eq!(
                    r.state().shutdown().unwrap_err().raw_os_error(),
                    Some(errno.raw_os_error())
                );
                assert!(budget.used() > 0);
            }
            drop(r);
            assert_eq!(budget.used(), 0);
        }
    }
}

#[test]
fn drop_retains_issuer_storage_without_a_second_panic() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    const CHILD: &str = "HONK_IO_TEARDOWN_TEST_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let thread = std::thread::current();
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", thread.name().unwrap(), "--nocapture"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&result.stdout);
        eprint!("{}", String::from_utf8_lossy(&result.stderr));
        assert!(
            result.status.success() && stdout.contains("1 passed"),
            "{}: {stdout}",
            result.status
        );
        return;
    }
    for mode in ["normal", "abandon", "unwind"] {
        let budget = MemoryBudget::new(2 << 20);
        let Some(mut r) = open(&budget, 1, 2) else {
            return;
        };
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
        r.register(0, socket.clone(), false).unwrap();
        r.state().k.enter_errors.push_back(rustix::io::Errno::BADF);
        let result = catch_unwind(AssertUnwindSafe(move || {
            if mode == "unwind" {
                panic!("original issuer panic");
            }
            if mode == "abandon" {
                r.abandon();
            }
            drop(r);
        }));
        match mode {
            "unwind" => assert_eq!(
                result.unwrap_err().downcast_ref::<&str>(),
                Some(&"original issuer panic")
            ),
            "abandon" => result.unwrap(),
            _ => assert!(
                result
                    .unwrap_err()
                    .downcast_ref::<String>()
                    .unwrap()
                    .contains("UDP ring teardown failed")
            ),
        }
        assert!(budget.used() > 0);
        assert_eq!(Arc::strong_count(&socket), 2);
    }
}
