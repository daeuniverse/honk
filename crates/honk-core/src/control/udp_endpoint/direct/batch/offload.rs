use super::*;
use std::mem::size_of_val;
use std::num::NonZeroU16;

#[repr(C)]
#[derive(Default)]
pub(in crate::control::udp_endpoint::direct) struct Control {
    _align: [libc::cmsghdr; 0],
    pub bytes: [u8; 32],
}

pub(in crate::control::udp_endpoint) fn enable_gro(socket: &UdpSocket) {
    let on: libc::c_int = 1;
    // SAFETY: UDP_GRO reads one native int. Refusal leaves ordinary recvmsg semantics intact.
    unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_UDP,
            libc::UDP_GRO,
            (&raw const on).cast(),
            size_of_val(&on) as _,
        );
    }
}

pub(super) fn stride(control: &[u8]) -> Result<Option<NonZeroU16>, &'static str> {
    // SAFETY: CMSG_LEN/SPACE are integer alignment operations, not pointer dereferences.
    let header = unsafe { libc::CMSG_LEN(0) as usize };
    let mut cursor = 0;
    let mut stride = None;
    while cursor < control.len() {
        let rest = &control[cursor..];
        if rest.len() < header {
            return Err("malformed_udp_cmsg");
        }
        // SAFETY: the complete header is within rest; the parser also accepts unaligned test input.
        let h = unsafe { rest.as_ptr().cast::<libc::cmsghdr>().read_unaligned() };
        #[cfg(target_env = "musl")]
        let len = h.cmsg_len as usize;
        #[cfg(not(target_env = "musl"))]
        let len = h.cmsg_len;
        let data = rest.get(header..len).ok_or("malformed_udp_cmsg")?;
        if h.cmsg_level == libc::SOL_UDP && h.cmsg_type == libc::UDP_GRO {
            if stride.is_some() {
                return Err("duplicate_udp_gro");
            }
            let n = libc::c_int::from_ne_bytes(data.try_into().map_err(|_| "malformed_udp_gro")?);
            stride = Some(
                u16::try_from(n)
                    .ok()
                    .and_then(NonZeroU16::new)
                    .ok_or("invalid_udp_gro_stride")?,
            );
        }
        if len == rest.len() {
            break;
        }
        let next = unsafe { libc::CMSG_SPACE(data.len() as _) as usize };
        if next > rest.len() {
            return Err("malformed_udp_cmsg");
        }
        cursor += next;
    }
    Ok(stride)
}

/// All slices borrow this one flow's funded FIFO and therefore have the same FD and exact peer.
/// A failed sendmsg accepted no segment. Never retry a successful send, including a short one.
pub(in crate::control::udp_endpoint) fn send(
    socket: &UdpSocket,
    target: &SockAddr,
    payloads: &[&[u8]],
    enabled: &mut bool,
) -> io::Result<usize> {
    assert!(
        !payloads.is_empty() && payloads.len() <= TURN,
        "invalid UDP offload batch size"
    );
    if *enabled && payloads.len() > 1 {
        let cap = if target.is_ipv4() { 65_507 } else { 65_527 };
        let (n, bytes) = honk_netstack::udp_gso_prefix(payloads, cap);
        if n > 1 {
            let stride = payloads[0].len() as u16;
            let mut iov = [libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 0,
            }; TURN];
            for (v, p) in iov.iter_mut().zip(&payloads[..n]) {
                v.iov_base = p.as_ptr().cast_mut().cast();
                v.iov_len = p.len();
            }
            let mut control = Control::default();
            // SAFETY: the single aligned control record and every borrowed iovec remain valid through sendmsg.
            let rc = unsafe {
                let mut msg: libc::msghdr = std::mem::zeroed();
                msg.msg_name = target.as_ptr().cast_mut().cast();
                msg.msg_namelen = target.len();
                msg.msg_iov = iov.as_mut_ptr();
                msg.msg_iovlen = n as _;
                msg.msg_control = control.bytes.as_mut_ptr().cast();
                let space = libc::CMSG_SPACE(size_of::<u16>() as _) as usize;
                assert!(space <= control.bytes.len());
                msg.msg_controllen = space as _;
                let h = libc::CMSG_FIRSTHDR(&msg);
                assert!(!h.is_null());
                (*h).cmsg_level = libc::SOL_UDP;
                (*h).cmsg_type = libc::UDP_SEGMENT;
                (*h).cmsg_len = libc::CMSG_LEN(size_of::<u16>() as _) as _;
                libc::CMSG_DATA(h).cast::<u16>().write_unaligned(stride);
                datagram_syscall(|| libc::sendmsg(socket.as_raw_fd(), &msg, libc::MSG_DONTWAIT))
            };
            match rc {
                Ok(sent) if sent == bytes => return Ok(n),
                Ok(_) => return Err(io::Error::other("short UDP_SEGMENT submission")),
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::EINVAL | libc::EIO | libc::ENOPROTOOPT | libc::EMSGSIZE)
                    ) =>
                {
                    *enabled = false
                }
                Err(e) => return Err(e),
            }
        }
    }
    super::send(socket, target, payloads)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[should_panic(expected = "invalid UDP offload batch size")]
    fn oversized_batch_is_refused_before_selecting_a_syscall() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let _ = send(
            &socket,
            &socket.local_addr().unwrap().into(),
            &[&[][..]; TURN + 1],
            &mut true,
        );
    }

    fn record_bytes(bytes: &[u8]) -> Vec<u8> {
        let mut c = Control::default();
        unsafe {
            let length = libc::CMSG_LEN(bytes.len() as _) as usize;
            let space = libc::CMSG_SPACE(bytes.len() as _) as usize;
            let p = c.bytes.as_mut_ptr().cast::<libc::cmsghdr>();
            (*p).cmsg_len = length as _;
            (*p).cmsg_level = libc::SOL_UDP;
            (*p).cmsg_type = libc::UDP_GRO;
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), libc::CMSG_DATA(p), bytes.len());
            c.bytes[..space].to_vec()
        }
    }
    fn record(n: i32) -> Vec<u8> {
        record_bytes(&n.to_ne_bytes())
    }
    #[test]
    fn gro_stride_rejects_truncation_duplicates_and_invalid_native_ints() {
        let good = record(1137);
        assert_eq!(stride(&good).unwrap().unwrap().get(), 1137);
        assert_eq!(stride(&[]), Ok(None));
        assert!(stride(&[good.as_slice(), good.as_slice()].concat()).is_err());
        for n in [0, -1, 65536] {
            assert!(stride(&record(n)).is_err());
        }
        assert!(stride(&good[..unsafe { libc::CMSG_LEN(4) as usize } - 1]).is_err());
        assert!(stride(&record_bytes(&1137u16.to_ne_bytes())).is_err());
    }
    #[test]
    fn gso_keeps_empty_short_tail_and_next_size_separate() {
        assert_eq!(
            honk_netstack::udp_gso_prefix(&[b"abcd", b"efgh", b"i", b"jklm"], 65507),
            (3, 9)
        );
        assert_eq!(
            honk_netstack::udp_gso_prefix(&[b"abcd", b"", b"efgh"], 65507),
            (1, 4)
        );
        assert_eq!(honk_netstack::udp_gso_prefix(&[b"", b"x"], 65507), (1, 0));
        assert_eq!(
            honk_netstack::udp_gso_prefix(&[b"abcd", b"efgh", b"jklm"], 8),
            (2, 8)
        );
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn rejected_gso_run_falls_back_without_losing_or_replaying_any_datagram() {
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let target = SockAddr::from(peer.local_addr().unwrap());
        let on: libc::c_int = 1;
        // Linux rejects UDP segmentation without a transmit checksum; ordinary IPv4 UDP still works.
        assert_eq!(
            unsafe {
                libc::setsockopt(
                    sender.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_NO_CHECK,
                    (&raw const on).cast(),
                    size_of_val(&on) as _,
                )
            },
            0
        );
        let data: &[&[u8]] = &[b"left", b"next", b"!"];
        let mut enabled = true;
        assert_eq!(send(&sender, &target, data, &mut enabled).unwrap(), 3);
        assert!(!enabled);
        assert_eq!(
            send(&sender, &target, &[b"", b"end"], &mut enabled).unwrap(),
            2
        );
        peer.set_nonblocking(true).unwrap();
        let mut buf = [0; 32];
        for expected in [b"left".as_slice(), b"next", b"!", b"", b"end"] {
            let (n, remote) = peer.recv_from(&mut buf).unwrap();
            assert_eq!(
                (&buf[..n], remote),
                (expected, sender.local_addr().unwrap())
            );
        }
        assert_eq!(
            peer.recv_from(&mut buf).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
    #[test]
    fn real_gro_keeps_the_unaccepted_cursor_and_short_tail() {
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        enable_gro(&peer);
        let target = SockAddr::from(peer.local_addr().unwrap());
        let packets: &[&[u8]] = &[b"first", b"other", b"!"];
        let mut enabled = true;
        assert_eq!(send(&sender, &target, packets, &mut enabled).unwrap(), 3);
        assert!(enabled);
        let mut buffers = [Buffer::new(), Buffer::new()];
        assert_eq!(super::super::receive(&peer, &mut buffers).unwrap(), 1);
        let b = &mut buffers[0];
        assert!(b.invalid.is_none());
        assert_eq!(b.peer, sender.local_addr().unwrap());
        assert_eq!(b.stride.unwrap().get(), 5);
        for (i, p) in packets.iter().enumerate() {
            assert_eq!(b.segments().collect::<Vec<_>>(), packets[i..]);
            assert_eq!(b.next_len(), p.len());
            assert_eq!(b.advance(), i + 1 == packets.len());
        }
    }
    #[test]
    fn truncated_ancillary_data_is_not_delivered_as_plain_udp() {
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let on: libc::c_int = 1;
        for (level, opt) in [
            (libc::SOL_SOCKET, libc::SO_TIMESTAMPNS),
            (libc::IPPROTO_IP, libc::IP_PKTINFO),
        ] {
            assert_eq!(
                unsafe {
                    libc::setsockopt(
                        peer.as_raw_fd(),
                        level,
                        opt,
                        (&raw const on).cast(),
                        size_of_val(&on) as _,
                    )
                },
                0
            );
        }
        sender
            .send_to(b"not a complete record", peer.local_addr().unwrap())
            .unwrap();
        let mut b = [Buffer::new()];
        assert_eq!(super::super::receive(&peer, &mut b).unwrap(), 1);
        assert_eq!(b[0].invalid, Some("truncated_direct_udp"));
    }
}
