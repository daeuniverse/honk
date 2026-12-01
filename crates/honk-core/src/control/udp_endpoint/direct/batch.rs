//! Pointer-bearing descriptors exist only during the synchronous syscall. They never move with a flow.
use super::{BUFFERS, Buffer, TURN};
use socket2::{SockAddr, SockAddrStorage};
use std::io;
use std::net::UdpSocket;
use std::os::fd::AsRawFd;

pub(in crate::control::udp_endpoint) mod offload;

pub(super) const SCRATCH_BYTES: usize = TURN
    * (size_of::<libc::mmsghdr>() + size_of::<libc::iovec>() + size_of::<&[u8]>())
    + BUFFERS * size_of::<SockAddrStorage>();

pub(in crate::control::udp_endpoint) fn send(
    socket: &UdpSocket,
    target: &SockAddr,
    payloads: &[&[u8]],
) -> io::Result<usize> {
    assert!(!payloads.is_empty() && payloads.len() <= TURN);
    // SAFETY: zero is a valid empty msghdr; only the initialized prefix is passed to Linux.
    let mut msgs: [libc::mmsghdr; TURN] = unsafe { std::mem::zeroed() };
    let mut iov = [libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    }; TURN];
    for ((msg, vec), data) in msgs.iter_mut().zip(&mut iov).zip(payloads) {
        vec.iov_base = data.as_ptr().cast_mut().cast();
        vec.iov_len = data.len();
        msg.msg_hdr.msg_name = target.as_ptr().cast_mut().cast();
        msg.msg_hdr.msg_namelen = target.len();
        msg.msg_hdr.msg_iov = vec;
        msg.msg_hdr.msg_iovlen = 1;
    }
    // SAFETY: the FD, target and immutable datagrams outlive all descriptors and this call.
    let n = unsafe {
        libc::sendmmsg(
            socket.as_raw_fd(),
            msgs.as_mut_ptr(),
            payloads.len() as _,
            libc::MSG_DONTWAIT as _,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let n = n as usize;
    if n == 0 {
        return Err(io::ErrorKind::WriteZero.into());
    }
    // UDP sends are atomic; a positive prefix is never retried.
    if msgs[..n]
        .iter()
        .zip(payloads)
        .any(|(m, b)| m.msg_len as usize != b.len())
    {
        return Err(io::Error::other(
            "short Direct UDP message in submitted prefix",
        ));
    }
    Ok(n)
}

pub(in crate::control::udp_endpoint) fn receive(
    socket: &UdpSocket,
    buffers: &mut [Buffer],
) -> io::Result<usize> {
    assert!(!buffers.is_empty() && buffers.len() <= BUFFERS);
    let mut addresses: [SockAddrStorage; BUFFERS] =
        std::array::from_fn(|_| SockAddrStorage::zeroed());
    let mut iov = [libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    }; BUFFERS];
    // SAFETY: recreating these empty headers restores name/control capacity and clears flags on reuse.
    let mut msgs: [libc::mmsghdr; BUFFERS] = unsafe { std::mem::zeroed() };
    for (((msg, vec), addr), buf) in msgs
        .iter_mut()
        .zip(&mut iov)
        .zip(&mut addresses)
        .zip(buffers.iter_mut())
    {
        vec.iov_base = buf.data.as_mut_ptr().cast();
        vec.iov_len = buf.data.len();
        msg.msg_hdr.msg_name = std::ptr::from_mut(addr).cast();
        msg.msg_hdr.msg_namelen = addr.size_of();
        msg.msg_hdr.msg_iov = vec;
        msg.msg_hdr.msg_iovlen = 1;
        msg.msg_hdr.msg_control = buf.control.bytes.as_mut_ptr().cast();
        msg.msg_hdr.msg_controllen = buf.control.bytes.len() as _;
    }
    // SAFETY: all output ranges are disjoint and fully writable for their stated extents.
    let n = unsafe {
        libc::recvmmsg(
            socket.as_raw_fd(),
            msgs.as_mut_ptr(),
            buffers.len() as _,
            libc::MSG_DONTWAIT as _,
            std::ptr::null_mut(),
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let n = n as usize;
    if n == 0 {
        return Err(io::Error::other("empty nonblocking recvmmsg result"));
    }
    for ((buf, msg), mut addr) in buffers[..n].iter_mut().zip(msgs).zip(addresses) {
        buf.len = msg.msg_len as usize;
        buf.invalid = (msg.msg_hdr.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0
            || buf.len > buf.data.len())
        .then_some("truncated_direct_udp");
        buf.offset = 0;
        buf.stride = None;
        if buf.invalid.is_none() {
            #[cfg(target_env = "musl")]
            let length = msg.msg_hdr.msg_controllen as usize;
            #[cfg(not(target_env = "musl"))]
            let length = msg.msg_hdr.msg_controllen;
            match buf
                .control
                .bytes
                .get(..length)
                .ok_or("malformed_udp_cmsg")
                .and_then(offload::stride)
            {
                Ok(stride) => buf.stride = stride,
                Err(reason) => buf.invalid = Some(reason),
            }
        }
        // SAFETY: addr is aligned and zero-initialized; validate the returned family and extent before conversion.
        let family = unsafe { addr.view_as::<libc::sockaddr_storage>().ss_family } as i32;
        let size = match family {
            libc::AF_INET => size_of::<libc::sockaddr_in>(),
            libc::AF_INET6 => size_of::<libc::sockaddr_in6>(),
            _ => 0,
        };
        if size == 0 || msg.msg_hdr.msg_namelen as usize != size {
            buf.invalid = Some("malformed_direct_peer");
            continue;
        }
        let address = unsafe { SockAddr::new(addr, msg.msg_hdr.msg_namelen) };
        buf.peer =
            super::source::normalize_socket_addr(address.as_socket().expect("validated IP family"));
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    #[test]
    fn mmsg_returns_only_the_committed_prefix_and_preserves_empty_datagrams() {
        for ip in ["127.0.0.1:0", "[::1]:0"] {
            let peer = UdpSocket::bind(ip).unwrap();
            let sender = UdpSocket::bind(ip).unwrap();
            let other = UdpSocket::bind(ip).unwrap();
            let target = SockAddr::from(peer.local_addr().unwrap());
            let oversized = vec![0; 65_536];
            let data: &[&[u8]] = &[b"first", b"", &oversized, b"last"];
            assert_eq!(send(&sender, &target, data).unwrap(), 2);
            assert_eq!(
                send(&sender, &target, &data[2..3])
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EMSGSIZE)
            );
            other.send_to(b"last", peer.local_addr().unwrap()).unwrap();
            let mut buf = std::array::from_fn::<_, BUFFERS, _>(|_| Buffer::new());
            assert_eq!(receive(&peer, &mut buf).unwrap(), 3);
            for ((b, bytes), source) in buf
                .iter()
                .zip([b"first".as_slice(), b"", b"last"])
                .zip([&sender, &sender, &other])
            {
                assert_eq!(
                    (&b.data[..b.len], b.peer),
                    (bytes, source.local_addr().unwrap())
                );
                assert!(b.invalid.is_none());
            }
            assert_eq!(
                receive(&peer, &mut buf).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
    }

    #[test]
    fn receive_distinguishes_mapped_peers_and_truncation_per_message() {
        let socket =
            socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None).unwrap();
        socket.set_only_v6(false).unwrap();
        socket
            .bind(&"[::]:0".parse::<SocketAddr>().unwrap().into())
            .unwrap();
        let peer: UdpSocket = socket.into();
        let port = peer.local_addr().unwrap().port();
        let v4 = UdpSocket::bind("127.0.0.1:0").unwrap();
        let v6 = UdpSocket::bind("[::1]:0").unwrap();
        v4.send_to(b"too long", ("127.0.0.1", port)).unwrap();
        v6.send_to(b"", ("::1", port)).unwrap();
        let mut buf = [Buffer::new(), Buffer::new()];
        buf[0].data = vec![0; 2].into_boxed_slice();
        assert_eq!(receive(&peer, &mut buf).unwrap(), 2);
        assert!(buf[0].invalid.is_some());
        assert_eq!(buf[0].peer, v4.local_addr().unwrap());
        assert_eq!(
            (buf[1].len, buf[1].invalid, buf[1].peer),
            (0, None, v6.local_addr().unwrap())
        );
    }
}
