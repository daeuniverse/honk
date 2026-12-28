use super::*;
use crate::udp::{BackendKind, BatchGrant};
use honk_netstack::MemoryBudget;
use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    time::{Duration, Instant},
};

#[cfg(all(
    target_arch = "x86_64",
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64"
))]
#[test]
fn standalone_credit_keeps_the_direct_queue_cell_layout() {
    assert_eq!(
        (
            size_of::<Buffer>(),
            align_of::<Buffer>(),
            size_of::<Option<Buffer>>()
        ),
        (120, 8, 120)
    );
}

const IO: BackendKind = BackendKind::Epoll;

fn buffers(n: usize, cap: usize) -> Vec<Buffer> {
    BatchGrant::reserve(
        |bytes| MemoryBudget::new(1 << 20).reserve(bytes).map(|r| (r, None)),
        n,
        cap,
        0,
    )
    .unwrap()
    .allocate()
    .0
}

#[test]
fn mutable_segments_preserve_the_receive_cursor_and_reject_invalid_records() {
    let mut b = Buffer::new(11);
    b.data.copy_from_slice(b"hdrABCDEFGH");
    b.offset = 3;
    b.len = 3;
    assert!(b.segments_mut().map(|p| p.len()).eq([0]));
    b.len = 11;
    b.stride = NonZeroU16::new(3);
    assert!(
        b.segments_mut()
            .map(|p| &*p)
            .eq([&b"ABC"[..], b"DEF", b"GH"])
    );
    assert!(!b.advance());
    {
        let mut suffix = b.segments_mut();
        suffix.next().unwrap().copy_from_slice(b"def");
        suffix.next().unwrap().copy_from_slice(b"gh");
        assert!(suffix.next().is_none());
    }
    assert_eq!(&*b.data, b"hdrABCdefgh");
    b.invalid = Some("truncated_udp_datagram");
    assert!(b.segments_mut().next().is_none());
}

#[test]
fn contiguous_slab_checks_segment_count_and_family_payload_limit_before_io() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    for (peer, cap) in [
        ("127.0.0.1:1", 65_507),
        ("[::ffff:127.0.0.1]:1", 65_507),
        ("[::1]:1", 65_527),
    ] {
        let target = peer.parse::<SocketAddr>().unwrap().into();
        for (len, stride) in [(0, 1), (1, 0), (65, 1), (cap + 1, u16::MAX)] {
            let mut gso = true;
            assert_eq!(
                IO.send_segmented(&socket, &target, &vec![1; len], stride, &mut gso)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
            assert!(gso);
        }
    }
}

#[test]
fn single_slab_gso_keeps_the_short_last_datagram() {
    for ip in ["127.0.0.1:0", "[::1]:0"] {
        let sender = UdpSocket::bind(ip).unwrap();
        let peer = UdpSocket::bind(ip).unwrap();
        let fd = peer.as_fd();
        IO.enable_packet_info(&fd).unwrap();
        IO.enable_gro(&fd).unwrap();
        let dest = peer.local_addr().unwrap().into();
        let mut gso = true;
        assert_eq!(
            IO.send_segmented(&sender.as_fd(), &dest, b"abcdef!", 3, &mut gso)
                .unwrap(),
            3
        );
        assert!(gso);
        let mut buf = [Buffer::new(32)];
        assert_eq!(
            IO.receive_with_meta(&fd, &mut buf, &mut [UdpRxMeta::default()])
                .unwrap(),
            1
        );
        assert!(buf[0].segments().eq([&b"abc"[..], b"def", b"!"]));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn refused_contiguous_gso_returns_one_exact_mmsg_prefix() {
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let dest = peer.local_addr().unwrap().into();
    set(&sender, libc::SOL_SOCKET, libc::SO_NO_CHECK, 1).unwrap();
    let slab: Vec<u8> = (0..127).collect();
    let mut gso = true;
    let k = IO
        .send_segmented(&sender, &dest, &slab, 2, &mut gso)
        .unwrap();
    assert_eq!(k, MAX_SEND);
    assert!(
        !gso,
        "kernel refusal must disable GSO for the remaining suffix"
    );
    assert_eq!(
        IO.send_segmented(&sender, &dest, &slab[k * 2..], 2, &mut gso)
            .unwrap(),
        32
    );
    peer.set_nonblocking(true).unwrap();
    let mut data = [0; 8];
    for segment in slab.chunks(2) {
        let n = peer.recv(&mut data).unwrap();
        assert_eq!(&data[..n], segment);
    }
    assert_eq!(
        peer.recv(&mut data).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
fn eopnotsupp_segmented_fallback_submits_only_the_reported_prefix() {
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_nonblocking(true).unwrap();
    let dest = peer.local_addr().unwrap().into();
    let slab: [u8; 2 * MAX_SEND + 1] = std::array::from_fn(|i| i as u8);
    let mut gso = true;
    let sent = IO
        .send_segmented_with_error(&sender, &dest, &slab, 2, &mut gso, libc::EOPNOTSUPP)
        .unwrap();
    assert!(!gso);
    assert_eq!(sent, MAX_SEND);

    let (prefix, tail) = slab.split_at(sent * 2);
    let mut buf = [0; 8];
    for expected in prefix.as_chunks::<2>().0 {
        let n = peer.recv(&mut buf).unwrap();
        assert_eq!(&buf[..n], expected);
    }
    assert_eq!(
        peer.recv(&mut buf).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );

    assert_eq!(
        IO.send_segmented(&sender, &dest, tail, 2, &mut gso)
            .unwrap(),
        1
    );
    let n = peer.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n], tail);
}

#[cfg(target_os = "linux")]
#[test]
fn blocked_first_slab_datagram_returns_would_block() {
    use std::os::{
        linux::net::SocketAddrExt,
        unix::net::{SocketAddr as UnixAddr, UnixDatagram},
    };
    // A full Unix datagram queue gives sendmmsg a deterministic EAGAIN without traffic shaping.
    let name = format!("honk-io-slab-{}", std::process::id());
    let address = UnixAddr::from_abstract_name(name.as_bytes()).unwrap();
    let peer = UnixDatagram::bind_addr(&address).unwrap();
    let sender = UnixDatagram::unbound().unwrap();
    sender.connect_addr(&address).unwrap();
    sender.set_nonblocking(true).unwrap();
    SockRef::from(&sender).set_send_buffer_size(4096).unwrap();
    loop {
        if let Err(e) = sender.send(b"x") {
            assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
            break;
        }
    }
    let dest = SockRef::from(&peer).local_addr().unwrap();
    assert_eq!(
        IO.send_segmented(&sender, &dest, b"ab", 1, &mut false)
            .unwrap_err()
            .kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
fn mmsg_returns_only_the_committed_prefix_and_preserves_empty_datagrams() {
    for ip in ["127.0.0.1:0", "[::1]:0"] {
        let peer = UdpSocket::bind(ip).unwrap();
        let sender = UdpSocket::bind(ip).unwrap();
        let other = UdpSocket::bind(ip).unwrap();
        let target = peer.local_addr().unwrap().into();
        let oversized = vec![0; 65_536];
        let data: &[&[u8]] = &[b"first", b"", &oversized, b"last"];
        assert_eq!(
            IO.send(&sender.as_fd() as &dyn AsFd, &target, data, &mut false)
                .unwrap(),
            2
        );
        assert_eq!(
            IO.send(&sender, &target, &data[2..3], &mut false)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EMSGSIZE)
        );
        other.send_to(b"last", peer.local_addr().unwrap()).unwrap();
        let mut buf = buffers(MAX_RECEIVE, 128);
        assert_eq!(IO.receive(&peer.as_fd(), &mut buf).unwrap(), 3);
        for ((b, bytes), source) in buf
            .iter()
            .zip([b"first".as_slice(), b"", b"last"])
            .zip([&sender, &sender, &other])
        {
            assert_eq!(
                (b.segments().next().unwrap(), b.peer()),
                (bytes, source.local_addr().unwrap())
            );
            assert!(b.invalid.is_none());
        }
        assert_eq!(
            IO.receive(&peer, &mut buf).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
}

#[test]
fn receive_distinguishes_mapped_peers_and_truncation_per_message() {
    let socket = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None).unwrap();
    socket.set_only_v6(false).unwrap();
    socket
        .bind(&"[::]:0".parse::<SocketAddr>().unwrap().into())
        .unwrap();
    let peer: UdpSocket = socket.into();
    IO.enable_packet_info(&peer).unwrap();
    let port = peer.local_addr().unwrap().port();
    let v4 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let v6 = UdpSocket::bind("[::1]:0").unwrap();
    let mut buf = buffers(2, 2);
    let mut meta = [UdpRxMeta::default(); 2];
    v6.send_to(b"ok", ("::1", port)).unwrap();
    assert_eq!(IO.receive_with_meta(&peer, &mut buf, &mut meta).unwrap(), 1);
    assert_eq!(buf[0].peer(), v6.local_addr().unwrap());
    v4.send_to(b"too long", ("127.0.0.1", port)).unwrap();
    v6.send_to(b"", ("::1", port)).unwrap();
    assert_eq!(IO.receive_with_meta(&peer, &mut buf, &mut meta).unwrap(), 2);
    assert_eq!(buf[0].invalid, Some("truncated_udp_datagram"));
    assert_eq!(buf[0].peer(), UdpRxMeta::default().peer);
    assert_eq!(meta[0], UdpRxMeta::default());
    assert_eq!(buf[0].next_len(), 2);
    assert!(buf[0].advance());
    assert!(buf[0].segments().next().is_none());
    assert_eq!(buf[1].segments().next(), Some(&b""[..]));
    assert_eq!(meta[1].peer, v6.local_addr().unwrap());
    assert_eq!(meta[1].local_ip, Some(Ipv6Addr::LOCALHOST.into()));
    v4.send_to(b"v4", ("127.0.0.1", port)).unwrap();
    assert_eq!(IO.receive_with_meta(&peer, &mut buf, &mut meta).unwrap(), 1);
    assert_eq!(buf[0].invalid, None);
    assert_eq!(meta[0].peer, v4.local_addr().unwrap());
    assert_eq!(meta[0].local_ip, Some(Ipv4Addr::LOCALHOST.into()));
    assert_ne!(meta[0].ifindex, 0);
}

#[test]
#[should_panic(expected = "invalid UDP offload batch size")]
fn oversized_batch_is_refused_before_selecting_a_syscall() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let _ = IO.send(
        &socket,
        &socket.local_addr().unwrap().into(),
        &[&[][..]; MAX_SEND + 1],
        &mut true,
    );
}

#[test]
fn gso_keeps_empty_short_tail_and_next_size_separate() {
    use honk_netstack::udp_gso_prefix as prefix;
    assert_eq!(prefix(&[b"abcd", b"efgh", b"i", b"jklm"], 65507), (3, 9));
    assert_eq!(prefix(&[b"abcd", b"", b"efgh"], 65507), (1, 4));
    assert_eq!(prefix(&[b"", b"abcd"], 65507), (1, 0));
    assert_eq!(prefix(&[b"abcd", b"efgh", b"jklm"], 8), (2, 8));
}

#[cfg(target_os = "linux")]
#[test]
fn rejected_gso_run_falls_back_without_losing_or_replaying_any_datagram() {
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let target = peer.local_addr().unwrap().into();
    // Linux rejects UDP_SEGMENT on a socket without TX checksums, but accepts ordinary IPv4 datagrams.
    set(&sender, libc::SOL_SOCKET, libc::SO_NO_CHECK, 1).unwrap();
    let mut gso = true;
    let data: &[&[u8]] = &[b"left", b"next", b"!"];
    assert_eq!(
        IO.send_reported(&sender, &target, data, &mut gso)
            .expect("refused GSO must retry the unsent datagrams"),
        (3, false)
    );
    assert!(!gso, "refused GSO must disable segmentation for this flow");
    assert_eq!(
        IO.send(&sender, &target, &[b"", b"end"], &mut gso).unwrap(),
        2
    );
    peer.set_nonblocking(true).unwrap();
    let mut buf = [0; 32];
    for expected in [b"left".as_slice(), b"next", b"!", b"", b"end"] {
        let (n, remote) = peer.recv_from(&mut buf).unwrap();
        assert_eq!(
            (&buf[..n], remote),
            (expected, sender.local_addr().unwrap())
        )
    }
    assert_eq!(
        peer.recv(&mut buf).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
fn real_gro_keeps_the_unaccepted_cursor_and_short_tail() {
    for ip in ["127.0.0.1:0", "[::1]:0"] {
        let sender = UdpSocket::bind(ip).unwrap();
        let peer = UdpSocket::bind(ip).unwrap();
        IO.enable_gro(&peer).unwrap();
        let packets: &[&[u8]] = &[b"first", b"other", b"!"];
        let mut enabled = true;
        assert_eq!(
            IO.send(
                &sender,
                &peer.local_addr().unwrap().into(),
                packets,
                &mut enabled
            )
            .unwrap(),
            3
        );
        assert!(enabled);
        let mut buf = buffers(2, 128);
        assert_eq!(IO.receive(&peer, &mut buf).unwrap(), 1);
        let b = &mut buf[0];
        assert!(b.invalid.is_none());
        assert_eq!(b.peer(), sender.local_addr().unwrap());
        assert_eq!(b.gro_stride().unwrap().get(), 5);
        for (i, p) in packets.iter().enumerate() {
            assert!(b.segments().eq(packets[i..].iter().copied()));
            assert_eq!(b.next_len(), p.len());
            assert_eq!(b.advance(), i + 1 == packets.len())
        }
    }
}

#[test]
fn truncated_ancillary_data_is_not_delivered_as_plain_udp() {
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    set(&peer, libc::SOL_SOCKET, libc::SO_TIMESTAMPNS, 1).unwrap();
    set(&peer, libc::IPPROTO_IP, libc::IP_PKTINFO, 1).unwrap();
    sender
        .send_to(b"not a complete record", peer.local_addr().unwrap())
        .unwrap();
    let mut b = buffers(1, 128);
    assert_eq!(IO.receive(&peer, &mut b).unwrap(), 1);
    assert_eq!(
        b[0].invalid,
        Some("truncated_udp_datagram"),
        "partial ancillary record was accepted"
    );
    assert!(b[0].segments().next().is_none());
}

#[test]
fn packet_info_ecn_and_gro_round_trip_and_reset_on_reuse() {
    // SAFETY: this NUL-terminated name is valid for the duration of the interface lookup.
    let index = unsafe { libc::if_nametoindex(c"lo".as_ptr()) };
    assert_ne!(index, 0);
    for (peer_ip, bind_ip, source) in [
        (
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
        ),
        (
            Ipv6Addr::LOCALHOST.into(),
            Ipv6Addr::UNSPECIFIED.into(),
            Ipv6Addr::LOCALHOST.into(),
        ),
    ] {
        let peer = UdpSocket::bind((peer_ip, 0)).unwrap();
        let sender = UdpSocket::bind((bind_ip, 0)).unwrap();
        IO.enable_gro(&peer).unwrap();
        IO.enable_packet_info(&peer).unwrap();
        let mut tx = UdpTxMeta::new(peer.local_addr().unwrap().into());
        tx.local_ip = Some(source);
        tx.ifindex = index;
        tx.ecn = Some(3);
        tx.gso_stride = NonZeroU16::new(4);
        let mut enabled = true;
        assert_eq!(
            IO.send_with_meta(&sender, &tx, &[b"abcd", b"EFGH", b"!"], &mut enabled)
                .unwrap(),
            3
        );
        assert!(enabled);
        let mut b = buffers(1, 128);
        let mut m = [UdpRxMeta::default()];
        assert_eq!(IO.receive_with_meta(&peer, &mut b, &mut m).unwrap(), 1);
        assert_eq!(b[0].invalid, None);
        assert!(b[0].segments().eq([b"abcd".as_slice(), b"EFGH", b"!"]));
        assert_eq!(
            m[0],
            UdpRxMeta {
                peer: (source, sender.local_addr().unwrap().port()).into(),
                local_ip: Some(peer_ip),
                ifindex: index,
                ecn: Some(3),
                gro_stride: NonZeroU16::new(4)
            }
        );
        tx.ecn = Some(0);
        assert_eq!(
            IO.send_with_meta(&sender, &tx, &[b""], &mut enabled)
                .unwrap(),
            1
        );
        assert_eq!(IO.receive_with_meta(&peer, &mut b, &mut m).unwrap(), 1);
        assert_eq!(
            (m[0].ecn, m[0].gro_stride, b[0].segments().next()),
            (Some(0), None, Some(&b""[..]))
        );
        tx.ecn = Some(4);
        assert_eq!(
            IO.send_with_meta(&sender, &tx, &[b"no"], &mut enabled)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        tx.ecn = None;
        tx.not_before = Some(Instant::now() + Duration::from_secs(60));
        assert_eq!(
            IO.send_with_meta(&sender, &tx, &[b"late"], &mut enabled)
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            IO.receive(&peer, &mut b).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
}

#[test]
fn outstanding_receive_cell_keeps_its_budget_after_pool_drop() {
    let budget = MemoryBudget::new(1 << 20);
    let cap = MemoryBudget::new(1 << 18);
    let (cells, owner) = BatchGrant::reserve(
        |n| Some((budget.reserve(n)?, Some(cap.reserve(n)?))),
        2,
        4096,
        64,
    )
    .unwrap()
    .allocate();
    let bytes = owner.0.bytes();
    assert!(bytes >= 2 * (4096 + size_of::<Buffer>()) + SCRATCH_BYTES + 64);
    let tight = MemoryBudget::new(bytes - 1);
    assert!(BatchGrant::reserve(|n| tight.reserve(n).map(|r| (r, None)), 2, 4096, 64).is_none());
    assert_eq!(tight.used(), 0);
    let mut cells = cells;
    let last = cells.pop().unwrap();
    drop((cells, owner));
    assert_eq!(budget.used(), bytes);
    assert_eq!(cap.used(), bytes);
    drop(last);
    assert_eq!(budget.used(), 0);
    assert_eq!(cap.used(), 0);
}

#[cfg(target_os = "linux")]
#[test]
fn rejected_gso_retains_source_and_ecn_on_each_plain_datagram() {
    let sender = UdpSocket::bind("0.0.0.0:0").unwrap();
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    set(&sender, libc::SOL_SOCKET, libc::SO_NO_CHECK, 1).unwrap();
    IO.enable_packet_info(&peer).unwrap();
    let mut tx = UdpTxMeta::new(peer.local_addr().unwrap().into());
    let source = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
    tx.local_ip = Some(source);
    tx.ecn = Some(2);
    let mut gso = true;
    let data: &[&[u8]] = &[b"abcd", b"efgh", b"!"];
    assert_eq!(IO.send_with_meta(&sender, &tx, data, &mut gso).unwrap(), 3);
    assert!(!gso);
    let mut b = buffers(3, 128);
    let mut meta = [UdpRxMeta::default(); 3];
    assert_eq!(IO.receive_with_meta(&peer, &mut b, &mut meta).unwrap(), 3);
    for ((cell, m), expected) in b.iter().zip(meta).zip(data) {
        assert_eq!(cell.segments().next(), Some(*expected));
        assert_eq!((m.peer.ip(), m.ecn, m.gro_stride), (source, Some(2), None));
    }
}

#[test]
fn recvmmsg_returns_sixteen_distinct_datagrams_in_one_call() {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut cells = buffers(16, 128);
    for i in 0..16 {
        sender.send_to(&[i], peer.local_addr().unwrap()).unwrap();
    }
    assert_eq!(IO.receive(&peer, &mut cells).unwrap(), 16);
    for (i, b) in cells.iter().enumerate() {
        assert_eq!(b.peer(), sender.local_addr().unwrap());
        assert!(b.segments().eq([[i as u8].as_slice()]));
    }
}

#[test]
fn receive_batch_reuses_prewired_descriptors_across_varying_batch_sizes_and_send_one() {
    use crate::udp::ReceiveBatch;
    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    receiver.set_nonblocking(true).unwrap();
    let dest = SockAddr::from(receiver.local_addr().unwrap());
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    sender.set_nonblocking(true).unwrap();
    let from = sender.local_addr().unwrap();

    let mut batch = ReceiveBatch::new(16, 2048);
    // Initial empty receive hits WouldBlock and dirties slot 0 only.
    assert_eq!(
        batch.receive(&receiver).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );

    // Send 16 -> 1 -> 5 datagrams via send_one and verify exact payload & peer after each wave.
    for wave in [16usize, 1, 5] {
        for i in 0..wave {
            let msg = [wave as u8, i as u8, 0xab];
            IO.send_one(&sender, &dest, &msg).unwrap();
        }
        let mut got = Vec::new();
        loop {
            match batch.receive(&receiver) {
                Ok(n) => {
                    for i in 0..n {
                        let (peer, data) = batch.single_segment_mut(i).expect("plain datagram");
                        assert_eq!(peer, from);
                        got.push(data.to_vec());
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("unexpected receive error: {e}"),
            }
        }
        let expected: Vec<Vec<u8>> = (0..wave).map(|i| vec![wave as u8, i as u8, 0xab]).collect();
        assert_eq!(got, expected);
    }
}

#[test]
fn receive_batch_freshly_derives_pointers_and_decodes_across_repeated_calls() {
    use crate::udp::ReceiveBatch;
    use std::ptr;

    unsafe fn write_slot(
        msg: *mut libc::mmsghdr,
        peer: SocketAddr,
        payload: &[u8],
        gro_stride: Option<i32>,
    ) {
        // SAFETY: `msg` points into the freshly prepared `mmsghdr` slice passed to `recv`.
        unsafe {
            let hdr = &raw mut (*msg).msg_hdr;
            assert_eq!((*hdr).msg_namelen as usize, size_of::<SockAddrStorage>());
            assert_eq!((*hdr).msg_controllen, 32 as _);
            assert_eq!((*hdr).msg_iovlen, 1);
            assert_eq!((*msg).msg_len, 0);

            match peer {
                SocketAddr::V4(v4) => {
                    let mut sin: libc::sockaddr_in = std::mem::zeroed();
                    sin.sin_family = libc::AF_INET as _;
                    sin.sin_port = v4.port().to_be();
                    sin.sin_addr = libc::in_addr {
                        s_addr: u32::from_ne_bytes(v4.ip().octets()),
                    };
                    ptr::copy_nonoverlapping(
                        (&raw const sin).cast::<u8>(),
                        (*hdr).msg_name.cast::<u8>(),
                        size_of::<libc::sockaddr_in>(),
                    );
                    (*hdr).msg_namelen = size_of::<libc::sockaddr_in>() as _;
                }
                SocketAddr::V6(v6) => {
                    let mut sin6: libc::sockaddr_in6 = std::mem::zeroed();
                    sin6.sin6_family = libc::AF_INET6 as _;
                    sin6.sin6_port = v6.port().to_be();
                    sin6.sin6_flowinfo = v6.flowinfo();
                    sin6.sin6_addr = libc::in6_addr {
                        s6_addr: v6.ip().octets(),
                    };
                    sin6.sin6_scope_id = v6.scope_id();
                    ptr::copy_nonoverlapping(
                        (&raw const sin6).cast::<u8>(),
                        (*hdr).msg_name.cast::<u8>(),
                        size_of::<libc::sockaddr_in6>(),
                    );
                    (*hdr).msg_namelen = size_of::<libc::sockaddr_in6>() as _;
                }
            }

            let iov = (*hdr).msg_iov;
            assert!((*iov).iov_len >= payload.len());
            ptr::copy_nonoverlapping(
                payload.as_ptr(),
                (*iov).iov_base.cast::<u8>(),
                payload.len(),
            );
            (*msg).msg_len = payload.len() as _;

            if let Some(stride) = gro_stride {
                let mut c = Control::<32>::default();
                let hdr_space = libc::CMSG_SPACE(size_of::<i32>() as _) as usize;
                let hdr_len = libc::CMSG_LEN(size_of::<i32>() as _) as usize;
                assert!(hdr_space <= c.bytes.len());
                let cmsg = c.bytes.as_mut_ptr().cast::<libc::cmsghdr>();
                (*cmsg).cmsg_level = libc::SOL_UDP;
                (*cmsg).cmsg_type = libc::UDP_GRO;
                #[cfg(target_env = "musl")]
                {
                    (*cmsg).cmsg_len = hdr_len as _;
                }
                #[cfg(not(target_env = "musl"))]
                {
                    (*cmsg).cmsg_len = hdr_len;
                }
                let data = libc::CMSG_DATA(cmsg);
                ptr::copy_nonoverlapping(stride.to_ne_bytes().as_ptr(), data, size_of::<i32>());
                ptr::copy_nonoverlapping(
                    c.bytes.as_ptr(),
                    (*hdr).msg_control.cast::<u8>(),
                    hdr_space,
                );
                (*hdr).msg_controllen = hdr_space as _;
            } else {
                (*hdr).msg_controllen = 0;
            }
        }
    }

    let mut batch = ReceiveBatch::new(4, 256);
    let peer1: SocketAddr = "127.0.0.1:40001".parse().unwrap();
    let peer2: SocketAddr = "127.0.0.2:40002".parse().unwrap();
    let peer3: SocketAddr = "[::1]:40003".parse().unwrap();

    // First receive: one plain IPv4 packet and one GRO-segmented IPv4 packet.
    let n1 = batch
        .receive_with(|msgs, count| {
            assert_eq!(count, 4);
            // SAFETY: slots 0 and 1 are within `0..count`.
            unsafe {
                write_slot(msgs.add(0), peer1, b"hello", None);
                write_slot(msgs.add(1), peer2, b"AABBCC!", Some(2));
            }
            Ok(2)
        })
        .unwrap();
    assert_eq!(n1, 2);
    assert_eq!(
        batch.single_segment_mut(0).map(|(p, s)| (p, &*s)),
        Some((peer1, &b"hello"[..]))
    );
    assert!(batch.single_segment_mut(1).is_none());
    let (got_peer, segs) = batch.buffer_segments_mut(1);
    assert_eq!(got_peer, peer2);
    let segs: Vec<Vec<u8>> = segs.map(|s| s.to_vec()).collect();
    assert_eq!(
        segs,
        vec![
            b"AA".to_vec(),
            b"BB".to_vec(),
            b"CC".to_vec(),
            b"!".to_vec()
        ]
    );

    // Empty poll between receives.
    let err = batch
        .receive_with(|_, _| Err(io::Error::from(io::ErrorKind::WouldBlock)))
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::WouldBlock);

    // Repeated receive: verify descriptors are freshly re-derived and prior GRO state is cleared.
    let n2 = batch
        .receive_with(|msgs, count| {
            assert_eq!(count, 4);
            // SAFETY: slots 0 and 1 are within `0..count`.
            unsafe {
                write_slot(msgs.add(0), peer3, b"ipv6-msg", None);
                write_slot(msgs.add(1), peer1, b"plain-again", None);
            }
            Ok(2)
        })
        .unwrap();
    assert_eq!(n2, 2);
    assert_eq!(
        batch.single_segment_mut(0).map(|(p, s)| (p, &*s)),
        Some((peer3, &b"ipv6-msg"[..]))
    );
    assert_eq!(
        batch.single_segment_mut(1).map(|(p, s)| (p, &*s)),
        Some((peer1, &b"plain-again"[..]))
    );
}
