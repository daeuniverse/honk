use super::*;
use crate::control::sockets;
use crate::control::tests::support::{addr, bytes_of};

#[cfg(target_os = "linux")]
#[test]
fn udp_listener_enables_reuse_port_before_bind() {
    use std::os::fd::AsRawFd;

    let first = sockets::new_udp_listener_socket(socket2::Domain::IPV4, true).unwrap();
    let mut enabled = 0i32;
    let mut enabled_len = std::mem::size_of_val(&enabled) as libc::socklen_t;
    let status = unsafe {
        libc::getsockopt(
            first.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_REUSEPORT,
            (&mut enabled as *mut i32).cast(),
            &mut enabled_len,
        )
    };
    assert_eq!(status, 0);
    assert_eq!(enabled, 1);

    first
        .bind(&SocketAddr::from(([127, 0, 0, 1], 0)).into())
        .unwrap();
    let addr = first.local_addr().unwrap();
    let second = sockets::new_udp_listener_socket(socket2::Domain::IPV4, true).unwrap();
    second.bind(&addr).unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn udp_receive_batch_preserves_order_metadata_and_cancellation() {
    let socket = sockets::bind_tproxy_udp_listeners(SocketAddr::from(([127, 0, 0, 1], 0)), 1)
        .unwrap()
        .pop()
        .unwrap();
    nix::sys::socket::setsockopt(&socket, nix::sys::socket::sockopt::Ipv4OrigDstAddr, &true)
        .unwrap();
    let local_addr = socket.local_addr().unwrap();
    let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let sender_addr = sender.local_addr().unwrap();
    for sequence in 0..9u8 {
        sender.send_to(&[sequence], local_addr).await.unwrap();
    }
    sender.send_to(&[], local_addr).await.unwrap();

    let mut batch = sockets::UdpRecvBatch::new().unwrap();
    sockets::recv_batch_from_with_orig_dst(&socket, local_addr, &mut batch)
        .await
        .unwrap();
    assert_eq!(batch.len(), 8);
    for index in 0..batch.len() {
        let (data, source, meta) = batch.packet(index).unwrap();
        assert_eq!(data, &[index as u8]);
        assert_eq!(source, sender_addr);
        assert_eq!(meta.original_dst_cmsg, Some(local_addr));
        assert_eq!(meta.packet_dst_ip, Some(local_addr.ip()));
        assert!(meta.packet_ifindex.is_some());
        assert_eq!(meta.local_addr, local_addr);
        assert_eq!(meta.packet_mark, None);
    }

    sockets::recv_batch_from_with_orig_dst(&socket, local_addr, &mut batch)
        .await
        .unwrap();
    assert_eq!(batch.len(), 2);
    assert_eq!(batch.packet(0).unwrap().0, &[8]);
    assert!(batch.packet(1).unwrap().0.is_empty());

    for sequence in 10..13u8 {
        sender.send_to(&[sequence], local_addr).await.unwrap();
    }
    sockets::recv_batch_from_with_orig_dst(&socket, local_addr, &mut batch)
        .await
        .unwrap();
    assert_eq!(batch.len(), 3);

    for sequence in 13..16u8 {
        sender.send_to(&[sequence], local_addr).await.unwrap();
    }
    sockets::recv_batch_from_with_orig_dst(&socket, local_addr, &mut batch)
        .await
        .unwrap();
    assert_eq!(batch.len(), 3);

    assert!(
        tokio::time::timeout(
            Duration::from_millis(10),
            sockets::recv_batch_from_with_orig_dst(&socket, local_addr, &mut batch),
        )
        .await
        .is_err()
    );
    for sequence in 16..25u8 {
        sender.send_to(&[sequence], local_addr).await.unwrap();
    }
    sockets::recv_batch_from_with_orig_dst(&socket, local_addr, &mut batch)
        .await
        .unwrap();
    assert_eq!(batch.len(), 1);
    assert_eq!(batch.packet(0).unwrap().0, &[16]);
    sockets::recv_batch_from_with_orig_dst(&socket, local_addr, &mut batch)
        .await
        .unwrap();
    assert_eq!(batch.len(), 8);
    for index in 0..batch.len() {
        assert_eq!(batch.packet(index).unwrap().0, &[index as u8 + 17]);
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn udp_receive_batch_rejects_truncated_slot_without_losing_next_packet() {
    let socket = sockets::bind_tproxy_udp_listeners(SocketAddr::from(([127, 0, 0, 1], 0)), 1)
        .unwrap()
        .pop()
        .unwrap();
    nix::sys::socket::setsockopt(&socket, nix::sys::socket::sockopt::Ipv4OrigDstAddr, &true)
        .unwrap();
    let local_addr = socket.local_addr().unwrap();
    let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sender.send_to(&[1, 2], local_addr).await.unwrap();
    sender.send_to(&[3], local_addr).await.unwrap();

    let mut batch = sockets::UdpRecvBatch::new_for_test(1).unwrap();
    sockets::recv_batch_from_with_orig_dst(&socket, local_addr, &mut batch)
        .await
        .unwrap();

    assert_eq!(batch.len(), 2);
    assert_eq!(
        batch.packet(0).unwrap_err().kind(),
        std::io::ErrorKind::InvalidData
    );
    assert_eq!(batch.packet(1).unwrap().0, &[3]);
}

#[cfg(target_os = "linux")]
#[test]
fn tc_interrupted_receive_rearms_each_attempt() {
    use std::cell::RefCell;
    #[derive(Debug, PartialEq)]
    enum Event {
        Begin(usize),
        Receive(Result<usize, i32>),
        Finish(usize, usize),
    }
    use Event::*;
    for end in [Err(libc::EAGAIN), Ok(3)] {
        let events = RefCell::new(Vec::new());
        let mut epoch = 1;
        let mut sequence = [Err(libc::EINTR), end].into_iter();
        let (result, evidence) = recv_attempts(
            &mut epoch,
            |epoch| {
                events.borrow_mut().push(Begin(*epoch));
                true
            },
            || {
                let result = sequence.next().expect("unexpected retry");
                events.borrow_mut().push(Receive(result));
                result.map_err(io::Error::from_raw_os_error)
            },
            |epoch, count| {
                events.borrow_mut().push(Finish(*epoch, count));
                *epoch += 1;
                Some(*epoch - 1)
            },
        );
        let mut expected = vec![
            Begin(1),
            Receive(Err(libc::EINTR)),
            Finish(1, 0),
            Begin(2),
            Receive(end),
        ];
        if let Ok(n) = end {
            expected.push(Finish(2, n));
        }
        assert_eq!(events.into_inner(), expected);
        assert_eq!(epoch, if end.is_ok() { 3 } else { 2 });
        assert_eq!(evidence, end.ok().map(|_| 2));
        let mut batch = UdpRecvBatch::new_for_test(1).unwrap();
        let finished = batch.finish_recv(
            result,
            addr("127.0.0.1:53"),
            #[cfg(feature = "legacy-tc")]
            None,
        );
        match end {
            Ok(n) => {
                finished.unwrap();
                assert_eq!((batch.len(), batch.limit), (n, UDP_RECV_BATCH_SIZE));
            }
            Err(errno) => {
                assert_eq!(finished.unwrap_err().raw_os_error(), Some(errno));
                assert_eq!((batch.len(), batch.limit), (0, 1));
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn tc_raw_meta_slot_isolation() {
    let [rx, tx] = std::array::from_fn(|_| std::net::UdpSocket::bind("[::1]:0").unwrap());
    let local = rx.local_addr().unwrap();
    let peer = tx.local_addr().unwrap();
    let mut batch = UdpRecvBatch::new_for_test(1).unwrap();
    let send = |middle: &[u8]| {
        for data in [b"".as_slice(), middle, b"z"] {
            tx.send_to(data, local).unwrap();
        }
    };
    let check = |batch: &UdpRecvBatch, tail, priority| {
        assert_eq!(batch.len(), 3);
        assert_eq!(batch.packet(0).unwrap().0, b"");
        assert_eq!(batch.packet(0).unwrap().1, peer);
        assert_eq!(
            batch
                .packet(1)
                .expect_err("bad middle slot accepted")
                .kind(),
            io::ErrorKind::InvalidData
        );
        let (payload, source, meta) = batch.packet(2).unwrap();
        assert_eq!(payload, b"z");
        assert_eq!(source, tail);
        assert_eq!(meta.packet_priority, priority);
        assert_eq!(meta.local_addr, local);
    };
    send(b"xy");
    batch.recv_now(&rx, local).unwrap();
    assert_ne!(batch.slots[1].msg_flags & libc::MSG_TRUNC, 0);
    check(&batch, peer, None);

    // Replay the actual three records with independent malformed kernel outputs.
    let tail = &mut batch.slots[2];
    let ip = "fe80::a".parse::<std::net::Ipv6Addr>().unwrap();
    let scoped = SocketAddr::V6(std::net::SocketAddrV6::new(ip, peer.port(), 42, 7));
    // SAFETY: the returned IPv6 name resides in initialized native address storage.
    let sin6 = unsafe { tail.name.view_as::<libc::sockaddr_in6>() };
    sin6.sin6_addr.s6_addr = ip.octets();
    sin6.sin6_scope_id = 7;
    sin6.sin6_flowinfo = 42;
    append_cmsg(
        &mut tail.control,
        &mut tail.msg_controllen,
        libc::SOL_SOCKET,
        libc::SO_PRIORITY,
        &81u32.to_ne_bytes(),
    );
    let finish = |batch: &mut UdpRecvBatch, result| {
        batch.finish_recv(
            result,
            local,
            #[cfg(feature = "legacy-tc")]
            None,
        )
    };
    for (flags, len, control_len) in [
        (libc::MSG_CTRUNC, 1, 0),
        (0, 2, 0),
        (0, 1, CMSG_CONTROL_CAPACITY + 1),
    ] {
        let bad = &mut batch.slots[1];
        bad.msg_flags = flags;
        bad.msg_len = len;
        bad.msg_controllen = control_len;
        finish(&mut batch, Ok(3)).unwrap();
        check(&batch, scoped, Some(81));
    }
    // Reuse uncleared control bytes: the new kernel lengths alone determine validity.
    send(b"y");
    batch.recv_now(&rx, local).unwrap();
    assert_eq!(batch.len(), 3);
    assert_eq!(batch.packet(1).unwrap().0, b"y");
    for i in 0..3 {
        let (_, source, meta) = batch.packet(i).unwrap();
        assert_eq!(source, peer);
        assert_eq!(meta.packet_priority, None);
    }
    let error = finish(&mut batch, Err(io::Error::from_raw_os_error(libc::EIO))).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EIO));
    assert_eq!((batch.len(), batch.limit), (0, UDP_RECV_BATCH_SIZE));
    assert_eq!(
        finish(&mut batch, Ok(0)).unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
    assert_eq!((batch.len(), batch.limit), (0, 1));
}

type AlignedTestCmsgStorage = honk_io::udp::Control<CMSG_CONTROL_CAPACITY>;

fn cmsg_len(data_len: usize) -> usize {
    // SAFETY: libc exposes CMSG_LEN as the platform ABI macro wrapper.
    unsafe { libc::CMSG_LEN(data_len as _) as usize }
}

fn cmsg_space(data_len: usize) -> usize {
    // SAFETY: libc exposes CMSG_SPACE as the platform ABI macro wrapper.
    unsafe { libc::CMSG_SPACE(data_len as _) as usize }
}

fn append_cmsg(
    storage: &mut AlignedTestCmsgStorage,
    used: &mut usize,
    cmsg_level: libc::c_int,
    cmsg_type: libc::c_int,
    data: &[u8],
) {
    let space = cmsg_space(data.len());
    assert!(*used + space <= storage.bytes.len());
    // SAFETY: all-zero is a valid initial representation for a raw test cmsg header.
    let mut header: libc::cmsghdr = unsafe { std::mem::zeroed::<libc::cmsghdr>() };
    header.cmsg_len = cmsg_len(data.len()) as _;
    header.cmsg_level = cmsg_level;
    header.cmsg_type = cmsg_type;
    // SAFETY: `AlignedTestCmsgStorage` is explicitly cmsghdr-aligned, the
    // checked range fits storage, and the header is initialized before use.
    unsafe {
        let ptr = storage
            .bytes
            .as_mut_ptr()
            .add(*used)
            .cast::<libc::cmsghdr>();
        assert_eq!(ptr as usize % std::mem::align_of::<libc::cmsghdr>(), 0);
        std::ptr::write(ptr, header);
    }
    let data_start = *used + cmsg_len(0);
    storage.bytes[data_start..data_start + data.len()].copy_from_slice(data);
    *used += space;
}

#[test]
fn udp_original_dst_cmsg_parser_walks_aligned_ipv4_multi_cmsg() {
    let original = ipv4_origdst([203, 0, 113, 10], 4444);
    let pktinfo = ipv4_pktinfo([198, 51, 100, 53]);
    let packet_mark = 0x1234_5678u32;
    let mut storage = AlignedTestCmsgStorage::default();
    let mut used = 0;
    append_cmsg(
        &mut storage,
        &mut used,
        libc::IPPROTO_IP,
        libc::IP_ORIGDSTADDR,
        bytes_of(&original),
    );
    append_cmsg(
        &mut storage,
        &mut used,
        libc::IPPROTO_IP,
        libc::IP_PKTINFO,
        bytes_of(&pktinfo),
    );
    append_cmsg(
        &mut storage,
        &mut used,
        libc::SOL_SOCKET,
        libc::SO_MARK,
        bytes_of(&packet_mark),
    );

    let metadata = parse_cmsg_control(&storage.bytes[..used], 0, addr("0.0.0.0:0")).unwrap();
    assert_eq!(metadata.original_dst_cmsg, Some(addr("203.0.113.10:4444")));
    assert_eq!(
        metadata.packet_dst_ip,
        Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
            198, 51, 100, 53
        )))
    );
    assert_eq!(metadata.packet_ifindex, Some(0));
    assert_eq!(metadata.packet_mark, Some(packet_mark));
}

#[test]
fn udp_original_dst_cmsg_parser_walks_aligned_ipv6_multi_cmsg() {
    let expected_original: std::net::Ipv6Addr = "2001:db8::4444".parse().unwrap();
    let expected_packet: std::net::Ipv6Addr = "2001:db8::53".parse().unwrap();
    let mut original: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    original.sin6_family = libc::AF_INET6 as _;
    original.sin6_port = 4444u16.to_be();
    original.sin6_addr = libc::in6_addr {
        s6_addr: expected_original.octets(),
    };
    let pktinfo = libc::in6_pktinfo {
        ipi6_addr: libc::in6_addr {
            s6_addr: expected_packet.octets(),
        },
        ipi6_ifindex: 7,
    };
    let mut storage = AlignedTestCmsgStorage::default();
    let mut used = 0;
    append_cmsg(
        &mut storage,
        &mut used,
        libc::IPPROTO_IPV6,
        libc::IPV6_ORIGDSTADDR,
        bytes_of(&original),
    );
    append_cmsg(
        &mut storage,
        &mut used,
        libc::IPPROTO_IPV6,
        libc::IPV6_PKTINFO,
        bytes_of(&pktinfo),
    );

    let metadata = parse_cmsg_control(&storage.bytes[..used], 0, addr("0.0.0.0:0")).unwrap();
    assert_eq!(
        metadata.original_dst_cmsg,
        Some(addr("[2001:db8::4444]:4444"))
    );
    assert_eq!(
        metadata.packet_dst_ip,
        Some(std::net::IpAddr::V6(expected_packet))
    );
    assert_eq!(metadata.packet_ifindex, Some(7));
    assert_eq!(metadata.packet_mark, None);
}

#[test]
fn udp_original_dst_cmsg_parser_uses_only_returned_control_length() {
    let pktinfo = ipv4_pktinfo([198, 51, 100, 53]);
    let mut storage = AlignedTestCmsgStorage::default();
    let mut used = 0;
    append_cmsg(
        &mut storage,
        &mut used,
        libc::IPPROTO_IP,
        libc::IP_PKTINFO,
        bytes_of(&pktinfo),
    );
    let returned_control_len = used;
    // Bytes beyond msg_controllen are not kernel-returned control data; make
    // them malformed to prove they cannot influence the parser.
    unsafe {
        // SAFETY: all-zero is a valid initial representation for a raw test cmsg header.
        let mut malformed_header: libc::cmsghdr = std::mem::zeroed::<libc::cmsghdr>();
        malformed_header.cmsg_len = 0;
        malformed_header.cmsg_level = libc::IPPROTO_IP;
        malformed_header.cmsg_type = libc::IP_PKTINFO;
        std::ptr::write(
            storage.bytes.as_mut_ptr().add(used).cast::<libc::cmsghdr>(),
            malformed_header,
        );
    }
    let malformed_len = used + cmsg_len(0);

    let metadata =
        parse_cmsg_control(&storage.bytes[..returned_control_len], 0, addr("0.0.0.0:0")).unwrap();
    assert_eq!(
        metadata.packet_dst_ip,
        Some("198.51.100.53".parse().unwrap())
    );
    let error =
        parse_cmsg_control(&storage.bytes[..malformed_len], 0, addr("0.0.0.0:0")).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

#[test]
fn udp_original_dst_cmsg_parser_fails_closed_on_truncation_or_ctrunc() {
    let mut storage = AlignedTestCmsgStorage::default();
    let mut used = 0;
    append_cmsg(
        &mut storage,
        &mut used,
        libc::IPPROTO_IP,
        libc::IP_ORIGDSTADDR,
        &[0; 1],
    );
    let error = parse_cmsg_control(&storage.bytes[..used], 0, addr("0.0.0.0:0")).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);

    let error = parse_cmsg_control(&storage.bytes[..used], libc::MSG_CTRUNC, addr("0.0.0.0:0"))
        .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

fn ipv4_origdst(ip: [u8; 4], port: u16) -> libc::sockaddr_in {
    let mut original: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    original.sin_family = libc::AF_INET as _;
    original.sin_port = port.to_be();
    original.sin_addr = libc::in_addr {
        s_addr: u32::from(std::net::Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3])).to_be(),
    };
    original
}

fn ipv4_pktinfo(ip: [u8; 4]) -> libc::in_pktinfo {
    libc::in_pktinfo {
        ipi_ifindex: 0,
        ipi_spec_dst: libc::in_addr { s_addr: 0 },
        ipi_addr: libc::in_addr {
            s_addr: u32::from(std::net::Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3])).to_be(),
        },
    }
}

#[test]
fn recognized_cmsgs_require_a_single_exact_length_record() {
    use libc::{IP_ORIGDSTADDR, IP_PKTINFO, IPPROTO_IP, SO_MARK, SOL_SOCKET};
    let original = ipv4_origdst([203, 0, 113, 10], 4444);
    let other = ipv4_origdst([198, 51, 100, 10], 53);
    let unspecified = ipv4_origdst([0; 4], 53);
    let pktinfo = ipv4_pktinfo([198, 51, 100, 53]);
    let mark = 0x1234_5678u32;
    let dst = bytes_of(&original);
    let info = bytes_of(&pktinfo);
    let mark = bytes_of(&mark);
    let mut oversized = dst.to_vec();
    oversized.push(0xab);
    let mut oversized_pkt = info.to_vec();
    oversized_pkt.extend_from_slice(&[0xde, 0xad]);
    // Equal, conflicting and unspecified+valid duplicates all have ambiguous provenance.
    for (level, kind, first, second) in [
        (IPPROTO_IP, IP_ORIGDSTADDR, oversized.as_slice(), None),
        (IPPROTO_IP, IP_PKTINFO, &oversized_pkt, None),
        (SOL_SOCKET, SO_MARK, &[1, 2, 3], None),
        (SOL_SOCKET, SO_MARK, &[1, 2, 3, 4, 5], None),
        (IPPROTO_IP, IP_ORIGDSTADDR, dst, Some(dst)),
        (IPPROTO_IP, IP_ORIGDSTADDR, dst, Some(bytes_of(&other))),
        (
            IPPROTO_IP,
            IP_ORIGDSTADDR,
            bytes_of(&unspecified),
            Some(dst),
        ),
        (IPPROTO_IP, IP_PKTINFO, info, Some(info)),
        (SOL_SOCKET, SO_MARK, mark, Some(mark)),
    ] {
        let mut storage = AlignedTestCmsgStorage::default();
        let mut used = 0;
        for data in std::iter::once(first).chain(second) {
            append_cmsg(&mut storage, &mut used, level, kind, data);
        }
        let error = parse_cmsg_control(&storage.bytes[..used], 0, addr("0.0.0.0:0")).unwrap_err();
        assert_eq!(
            error.kind(),
            std::io::ErrorKind::InvalidData,
            "cmsg {level}/{kind}"
        );
    }
}

#[test]
fn udp_original_dst_cmsg_parser_skips_unknown_cmsg_with_padding() {
    let original = ipv4_origdst([203, 0, 113, 10], 4444);
    let pktinfo = ipv4_pktinfo([198, 51, 100, 53]);
    let mut storage = AlignedTestCmsgStorage::default();
    let mut used = 0;
    // Unknown record with a non-aligned-looking payload still consumes CMSG_SPACE.
    append_cmsg(
        &mut storage,
        &mut used,
        libc::IPPROTO_IP,
        0x7fff, // not a recognized ORIGDST/PKTINFO type
        &[0x11, 0x22, 0x33],
    );
    append_cmsg(
        &mut storage,
        &mut used,
        libc::IPPROTO_IP,
        libc::IP_ORIGDSTADDR,
        bytes_of(&original),
    );
    append_cmsg(
        &mut storage,
        &mut used,
        libc::IPPROTO_IP,
        0x7ffe,
        &[0xaa, 0xbb],
    );
    append_cmsg(
        &mut storage,
        &mut used,
        libc::IPPROTO_IP,
        libc::IP_PKTINFO,
        bytes_of(&pktinfo),
    );

    let metadata = parse_cmsg_control(&storage.bytes[..used], 0, addr("0.0.0.0:0")).unwrap();
    assert_eq!(metadata.original_dst_cmsg, Some(addr("203.0.113.10:4444")));
    assert_eq!(
        metadata.packet_dst_ip,
        Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
            198, 51, 100, 53
        )))
    );
    assert_eq!(metadata.packet_ifindex, Some(0));
    assert_eq!(metadata.packet_mark, None);
}

#[test]
fn optional_priority_cmsg_cannot_reject_or_relabel_packet_marks() {
    for (priorities, expected) in [
        (vec![42u32.to_ne_bytes().to_vec()], Some(42)),
        (vec![vec![1, 2, 3]], None),
        (
            vec![42u32.to_ne_bytes().to_vec(), 43u32.to_ne_bytes().to_vec()],
            None,
        ),
        (vec![vec![], 42u32.to_ne_bytes().to_vec()], None),
    ] {
        let mut storage = AlignedTestCmsgStorage::default();
        let mut used = 0;
        append_cmsg(
            &mut storage,
            &mut used,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &77u32.to_ne_bytes(),
        );
        for priority in priorities {
            append_cmsg(
                &mut storage,
                &mut used,
                libc::SOL_SOCKET,
                libc::SO_PRIORITY,
                &priority,
            );
        }
        let meta = parse_cmsg_control(&storage.bytes[..used], 0, addr("127.0.0.1:53")).unwrap();
        assert_eq!(meta.packet_mark, Some(77));
        assert_eq!(meta.packet_priority, expected);
    }
}

#[cfg(all(feature = "legacy-tc", target_os = "linux"))]
#[test]
#[ignore = "requires Linux 6.12+ and root; run in the eBPF VM"]
fn netns_udp_receive_trace_preserves_batch_slots_and_lifetime() -> anyhow::Result<()> {
    use socket2::Protocol;
    std::thread::spawn(|| -> anyhow::Result<()> {
        nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNET)?;
        let mut netlink = crate::netlink::NlSock::new()?;
        let (loopback, _) = netlink.get_link("lo")?;
        netlink.set_link_up(loopback, true)?;
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                let (bpf, trace) = crate::ebpf::real::receive_trace::ReceiveTrace::load_for_test()?;
                for address in [addr("127.0.0.1:0"), addr("[::1]:0")] {
                    for native in [false, true] {
                        let receiver = build_tproxy_udp(address, false, true)?;
                        if native && set_so_recvpriority(&receiver).is_err() {
                            continue; // Linux 6.12 is required to exercise the fallback above.
                        }
                        let local = receiver.local_addr()?;
                        let sender = Socket::new(
                            Domain::for_address(address),
                            Type::DGRAM,
                            Some(Protocol::UDP),
                        )?;
                        sender.bind(&address.into())?;
                        let mut batch = UdpRecvBatch::new_for_test(1)?;
                        if !native {
                            batch.register_trace(&receiver, &trace)?;
                            assert!(trace.register(receiver.as_raw_fd()).is_err());
                        }
                        if address.is_ipv4() {
                            let raw = Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::UDP))?;
                            raw.set_priority(999)?;
                            let mut corrupt = [0u8; 10];
                            corrupt[..2].copy_from_slice(&12345u16.to_be_bytes());
                            corrupt[2..4].copy_from_slice(&local.port().to_be_bytes());
                            corrupt[4..6].copy_from_slice(&10u16.to_be_bytes());
                            let mut sum =
                                0x7f01u32 * 2 + 17 + 10 + 12345 + u32::from(local.port()) + 10;
                            while sum > 0xffff {
                                sum = (sum & 0xffff) + (sum >> 16);
                            }
                            let bad_checksum = if !(sum as u16) == 1 { 2u16 } else { 1 };
                            corrupt[6..8].copy_from_slice(&bad_checksum.to_be_bytes());
                            raw.send_to(&corrupt, &local.into())?;
                        }
                        for sequence in 0..8u8 {
                            sender.set_priority(if sequence == 4 {
                                0
                            } else {
                                100 + sequence as u32
                            })?;
                            set_so_mark(&sender, 200 + sequence as u32)?;
                            let bytes = [sequence; 2];
                            let size = match sequence {
                                0 => 0,
                                3 => 2,
                                _ => 1,
                            };
                            sender.send_to(&bytes[..size], &local.into())?;
                        }
                        batch.recv_now(&receiver, local)?;
                        assert_eq!(batch.len(), 8);
                        for index in 0..8 {
                            if index == 3 {
                                assert_eq!(
                                    batch.packet(index).unwrap_err().kind(),
                                    io::ErrorKind::InvalidData
                                );
                                continue;
                            }
                            let (payload, _, meta) = batch.packet(index).unwrap();
                            if index == 0 {
                                assert!(payload.is_empty());
                            } else {
                                assert_eq!(payload, &[index as u8]);
                            }
                            assert_eq!(meta.packet_mark, Some(200 + index as u32));
                            assert_eq!(
                                meta.packet_priority,
                                Some(if index == 4 { 0 } else { 100 + index as u32 })
                            );
                        }
                        assert_eq!(
                            batch.recv_now(&receiver, local).unwrap_err().kind(),
                            io::ErrorKind::WouldBlock
                        );
                        sender.set_priority(555)?;
                        sender.send_to(b"x", &local.into())?;
                        batch.recv_now(&receiver, local)?;
                        assert_eq!(batch.packet(0).unwrap().2.packet_priority, Some(555));
                        drop(batch);
                        if !native {
                            drop(trace.register(receiver.as_raw_fd())?);
                        }
                    }
                }
                drop(bpf);
                drop(trace);
                Ok(())
            })
    })
    .join()
    .expect("receive trace namespace thread")
}

#[cfg(all(feature = "legacy-tc", target_os = "linux"))]
#[test]
#[ignore = "requires an isolated root network namespace; run via just test-netns"]
fn netns_transparent_udp_batches_preserve_queued_packet_marks() -> anyhow::Result<()> {
    std::thread::spawn(|| -> anyhow::Result<()> {
        nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNET)?;
        let mut netlink = crate::netlink::NlSock::new()?;
        let (loopback, _) = netlink.get_link("lo")?;
        netlink.set_link_up(loopback, true)?;
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(async {
                for address in [
                    SocketAddr::from(([127, 0, 0, 1], 0)),
                    SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 0)),
                ] {
                    let receiver = build_tproxy_udp(address, false, true)?;
                    let local = receiver.local_addr()?;
                    let sender = std::net::UdpSocket::bind(address)?;
                    let source = sender.local_addr()?;
                    let marks = [
                        UdpDnsRoute::new(OutboundIndex::UserBase as u8, 1)
                            .unwrap()
                            .to_mark(),
                        UdpDnsRoute::new(OutboundIndex::ControlPlaneRouting as u8, 1)
                            .unwrap()
                            .to_mark(),
                        0,
                    ];
                    let mut batch = UdpRecvBatch::new()?;
                    for (first, count) in [(0u8, 10u8), (10, 3)] {
                        for sequence in first..first + count {
                            set_so_mark(&sender, marks[usize::from(sequence) % marks.len()])?;
                            sender.send_to(&[sequence], local)?;
                        }
                        let mut received = 0;
                        while received < count {
                            tokio::time::timeout(
                                Duration::from_secs(2),
                                recv_batch_from_with_orig_dst(&receiver, local, &mut batch),
                            )
                            .await??;
                            for index in 0..batch.len() {
                                let (data, peer, metadata) =
                                    batch.packet(index).expect("valid marked datagram");
                                let sequence = first + received;
                                assert_eq!(data, &[sequence]);
                                assert_eq!(peer, source);
                                assert_eq!(metadata.original_dst_cmsg, Some(local));
                                assert_eq!(metadata.packet_dst_ip, Some(local.ip()));
                                assert_eq!(
                                    metadata.packet_mark,
                                    Some(marks[usize::from(sequence) % marks.len()])
                                );
                                received += 1;
                            }
                        }
                    }
                }
                Ok(())
            })
    })
    .join()
    .expect("UDP mark namespace thread")
}

#[test]
fn reply_send_errors_about_the_destination_keep_the_socket() {
    for code in [libc::EHOSTUNREACH, libc::ECONNREFUSED, libc::EMSGSIZE] {
        assert!(send_error_is_destination_specific(
            &io::Error::from_raw_os_error(code)
        ));
    }
    for code in [libc::EBADF, libc::ENOTSOCK, libc::EIO] {
        assert!(!send_error_is_destination_specific(
            &io::Error::from_raw_os_error(code)
        ));
    }
    assert!(!send_error_is_destination_specific(&io::Error::other(
        "no os code"
    )));
}

/// A client that vanishes without FIN/RST must not pin its relay forever:
/// accepted sockets are probed and a silent peer is cut within hours.
#[cfg(target_os = "linux")]
#[test]
fn accepted_client_sockets_detect_a_vanished_peer() {
    let listener = sockets::bind_tproxy_tcp(SocketAddr::from(([127, 0, 0, 1], 0)), 0).unwrap();
    let _client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (accepted, _) = listener.accept().unwrap();

    let socket = socket2::SockRef::from(&accepted);
    assert!(socket.keepalive().unwrap(), "probes must be enabled");
    assert_eq!(
        socket.tcp_keepalive_time().unwrap(),
        Duration::from_secs(3600)
    );
    assert_eq!(
        socket.tcp_keepalive_interval().unwrap(),
        Duration::from_secs(15)
    );
    assert_eq!(socket.tcp_keepalive_retries().unwrap(), 4);
}

#[cfg(target_os = "linux")]
#[test]
fn udp_reply_sndbuf_obeys_the_kernel_ceiling_for_each_tier() {
    let maximum: usize = std::fs::read_to_string("/proc/sys/net/core/wmem_max")
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, None).unwrap();
    for (cached, request) in [(false, 512 << 10), (true, 2 << 20)] {
        socket.set_send_buffer_size(4096).unwrap();
        let expected = 2 * request.min(maximum);
        assert_ne!(socket.send_buffer_size().unwrap(), expected);
        configure_udp_reply_sndbuf(&socket, cached);
        assert_eq!(socket.send_buffer_size().unwrap(), expected);
    }
}

#[cfg(all(feature = "legacy-tc", target_os = "linux"))]
#[test]
#[ignore = "requires the disposable netns VM and a 16 MiB kernel send buffer ceiling"]
fn netns_udp_and_dns_reply_socket_sndbuf() -> anyhow::Result<()> {
    // wmem_max is shared but read-only in a child netns on both CI kernels.
    const CEILING: &str = "/proc/sys/net/core/wmem_max";
    crate::test_support::netns::require_disposable_vm()?;
    let previous = std::fs::read_to_string(CEILING)?;
    std::fs::write(CEILING, "16777216")?;
    let result = std::thread::spawn(|| -> anyhow::Result<()> {
        crate::test_support::netns::enter_with_loopback()?;
        assert_eq!(std::fs::read_to_string(CEILING)?.trim(), "16777216");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()?;
        let _reactor = runtime.enter();
        for addr in [addr("127.0.0.1:0"), addr("[::1]:0")] {
            let probe = Socket::new(Domain::for_address(addr), Type::DGRAM, None)?;
            probe.set_send_buffer_size(32 << 20)?;
            assert_eq!(probe.send_buffer_size()?, 2 * (16 << 20));
            let ordinary = new_udp_reply_socket(addr)?;
            let dns = new_dns_reply_socket(addr.is_ipv6())?;
            assert_eq!(
                socket2::SockRef::from(&ordinary).send_buffer_size()?,
                1 << 20
            );
            assert_eq!(socket2::SockRef::from(&dns).send_buffer_size()?, 4 << 20);
            assert_eq!(dns.local_addr()?.port(), 53);
        }
        Ok(())
    })
    .join();
    std::fs::write(CEILING, previous)?;
    result.expect("isolated UDP reply socket namespace")
}
