use super::*;
use crate::udp::BackendKind;
use std::{
    net::UdpSocket,
    time::{Duration, Instant},
};
type Ring = UdpRing<Arc<UdpSocket>, Box<[u8]>>;
fn open(b: &Arc<MemoryBudget>, n: usize, p: usize) -> Option<Ring> {
    match Ring::new(b, n, p, 2048) {
        Ok(r) => Some(r),
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(
                    libc::EPERM
                        | libc::EACCES
                        | libc::ENOSYS
                        | libc::EINVAL
                        | libc::ENOMEM
                        | libc::EOPNOTSUPP
                )
            ) =>
        {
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
fn unfunded_ring_does_not_consume_any_credit() {
    let b = MemoryBudget::new(1024);
    assert!(matches!(Ring::new(&b,4,4,2048),Err(e) if e.kind()==io::ErrorKind::OutOfMemory));
    assert_eq!(b.used(), 0);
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
