//! All message pointers are scoped to one nonblocking syscall. The caller retains its epoll FD.

use super::{Buffer, MAX_RECEIVE, MAX_SEND, UdpRxMeta, UdpTxMeta};
use socket2::{SockAddr, SockAddrStorage, SockRef};
use std::{
    io,
    mem::size_of_val,
    net::IpAddr,
    num::NonZeroU16,
    os::fd::{AsFd, AsRawFd},
    ptr,
};

pub(super) mod control;

pub(super) use control::Control;

pub(super) const FULL_CONTROL: usize = 128;
const TX_SCRATCH: usize = MAX_SEND
    * (size_of::<libc::mmsghdr>() + size_of::<libc::iovec>() + size_of::<&[u8]>())
    + size_of::<Control<FULL_CONTROL>>();
const RX_SCRATCH: usize = MAX_RECEIVE
    * (size_of::<libc::mmsghdr>()
        + size_of::<libc::iovec>()
        + size_of::<SockAddrStorage>()
        + size_of::<Control<FULL_CONTROL>>());
pub(super) const SCRATCH_BYTES: usize = if TX_SCRATCH > RX_SCRATCH {
    TX_SCRATCH
} else {
    RX_SCRATCH
};

// The existing queue admits descriptor and address storage together. They are not
// both live on either syscall; the shared credit owner fits in the same reservation.
pub(super) const BATCH_OVERHEAD: usize = MAX_SEND
    * (size_of::<libc::mmsghdr>() + size_of::<libc::iovec>() + size_of::<&[u8]>())
    + MAX_RECEIVE * (size_of::<SockAddrStorage>() + size_of::<Control<FULL_CONTROL>>());
const _: () = assert!(
    BATCH_OVERHEAD
        >= SCRATCH_BYTES + size_of::<honk_netstack::MemoryReservation>() + 2 * size_of::<usize>()
);

#[inline]
fn syscall(mut call: impl FnMut() -> isize) -> io::Result<usize> {
    loop {
        let n = call();
        if n >= 0 {
            return Ok(n as usize);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

pub(super) fn set(socket: &(impl AsFd + ?Sized), level: i32, opt: i32, on: i32) -> io::Result<()> {
    // SAFETY: the borrowed socket is live and each option here reads exactly one native int.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_fd().as_raw_fd(),
            level,
            opt,
            (&raw const on).cast(),
            size_of_val(&on) as _,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub(super) fn enable_gro(socket: &(impl AsFd + ?Sized)) -> io::Result<()> {
    set(socket, libc::SOL_UDP, libc::UDP_GRO, 1)
}

pub(super) fn enable_packet_info(socket: &(impl AsFd + ?Sized)) -> io::Result<()> {
    let fd = socket.as_fd();
    let sock = SockRef::from(&fd);
    let v4 = if sock.local_addr()?.is_ipv6() {
        set(socket, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1)?;
        set(socket, libc::IPPROTO_IPV6, libc::IPV6_RECVTCLASS, 1)?;
        !sock.only_v6()?
    } else {
        true
    };
    if v4 {
        set(socket, libc::IPPROTO_IP, libc::IP_PKTINFO, 1)?;
        set(socket, libc::IPPROTO_IP, libc::IP_RECVTOS, 1)?;
    }
    Ok(())
}

#[inline]
fn vector(data: &[u8]) -> libc::iovec {
    libc::iovec {
        iov_base: data.as_ptr().cast_mut().cast(),
        iov_len: data.len(),
    }
}

fn destination(msg: &mut libc::msghdr, target: &SockAddr, control: &[u8]) {
    msg.msg_name = target.as_ptr().cast_mut().cast();
    msg.msg_namelen = target.len();
    if !control.is_empty() {
        msg.msg_control = control.as_ptr().cast_mut().cast();
        msg.msg_controllen = control.len() as _;
    }
}

fn mmsg(
    socket: &(impl AsFd + ?Sized),
    target: &SockAddr,
    payloads: &[&[u8]],
    control: &[u8],
) -> io::Result<usize> {
    // SAFETY: zero is an empty mmsghdr. Only the initialized prefix is passed to Linux.
    let mut msgs: [libc::mmsghdr; MAX_SEND] = unsafe { std::mem::zeroed() };
    let mut iov = [libc::iovec {
        iov_base: ptr::null_mut(),
        iov_len: 0,
    }; MAX_SEND];
    for ((m, v), p) in msgs.iter_mut().zip(&mut iov).zip(payloads) {
        *v = vector(p);
        m.msg_hdr.msg_iov = v;
        m.msg_hdr.msg_iovlen = 1;
        destination(&mut m.msg_hdr, target, control);
    }
    // SAFETY: the peer, ancillary data, payloads and descriptors outlive this synchronous send.
    let n = syscall(|| unsafe {
        libc::sendmmsg(
            socket.as_fd().as_raw_fd(),
            msgs.as_mut_ptr(),
            payloads.len() as _,
            libc::MSG_DONTWAIT as _,
        ) as isize
    })?;
    if n == 0 {
        return Err(io::ErrorKind::WriteZero.into());
    }
    if msgs[..n]
        .iter()
        .zip(payloads)
        .any(|(m, b)| m.msg_len as usize != b.len())
    {
        return Err(io::Error::other("short UDP message in submitted prefix"));
    }
    Ok(n)
}

fn segmented(
    socket: &(impl AsFd + ?Sized),
    target: &SockAddr,
    payloads: &[&[u8]],
    control: &[u8],
) -> io::Result<usize> {
    let mut iov = [libc::iovec {
        iov_base: ptr::null_mut(),
        iov_len: 0,
    }; MAX_SEND];
    for (v, p) in iov.iter_mut().zip(payloads) {
        *v = vector(p)
    }
    // SAFETY: zero is an empty msghdr. All pointers refer to initialized, live storage for this call.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    destination(&mut msg, target, control);
    msg.msg_iov = iov.as_mut_ptr();
    msg.msg_iovlen = payloads.len() as _;
    // SAFETY: sendmsg borrows these immutable datagrams; the producer never retains a pointer.
    syscall(|| unsafe { libc::sendmsg(socket.as_fd().as_raw_fd(), &msg, libc::MSG_DONTWAIT) })
}

fn gso_sent(sent: io::Result<usize>, bytes: usize, gso: &mut bool) -> io::Result<bool> {
    match sent {
        Ok(sent) if sent == bytes => Ok(true),
        Ok(_) => Err(io::Error::other("short UDP_SEGMENT submission")),
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(
                    libc::EINVAL
                        | libc::EIO
                        | libc::ENOPROTOOPT
                        | libc::EMSGSIZE
                        | libc::EOPNOTSUPP
                )
            ) =>
        {
            *gso = false;
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

pub(in crate::udp) fn gso_payload_cap(target: &SockAddr) -> usize {
    if target
        .as_socket()
        .is_some_and(|a| a.ip().to_canonical().is_ipv4())
    {
        65_507
    } else {
        65_527
    }
}

#[inline]
fn submit<const N: usize>(
    socket: &(impl AsFd + ?Sized),
    target: &SockAddr,
    payloads: &[&[u8]],
    gso: &mut bool,
    required: Option<NonZeroU16>,
    control: &mut Control<N>,
    base: usize,
) -> io::Result<(usize, bool)> {
    assert!(
        !payloads.is_empty() && payloads.len() <= MAX_SEND,
        "invalid UDP offload batch size"
    );
    if *gso
        && payloads.len() > 1
        && required.is_none_or(|s| usize::from(s.get()) == payloads[0].len())
    {
        let (n, bytes) = honk_netstack::udp_gso_prefix(payloads, gso_payload_cap(target));
        if n > 1 {
            let mut end = base;
            control::segment(control, &mut end, payloads[0].len() as u16);
            if gso_sent(
                segmented(socket, target, &payloads[..n], &control.bytes[..end]),
                bytes,
                gso,
            )? {
                return Ok((n, true));
            }
        }
    }
    // On fallback retain source/ECN control, never the rejected UDP_SEGMENT record.
    mmsg(socket, target, payloads, &control.bytes[..base]).map(|n| (n, false))
}

pub(super) fn send_plain(
    socket: &(impl AsFd + ?Sized),
    target: &SockAddr,
    payloads: &[&[u8]],
    gso: &mut bool,
) -> io::Result<(usize, bool)> {
    submit(
        socket,
        target,
        payloads,
        gso,
        None,
        &mut Control::<32>::default(),
        0,
    )
}

pub(super) fn send_segmented(
    socket: &(impl AsFd + ?Sized),
    peer: &SockAddr,
    slab: &[u8],
    segment_size: u16,
    gso: &mut bool,
) -> io::Result<usize> {
    send_segmented_with(socket, peer, slab, segment_size, gso, |control| {
        segmented(socket, peer, &[slab], control)
    })
}

pub(super) fn send_segmented_with(
    socket: &(impl AsFd + ?Sized),
    peer: &SockAddr,
    slab: &[u8],
    segment_size: u16,
    gso: &mut bool,
    send_gso: impl FnOnce(&[u8]) -> io::Result<usize>,
) -> io::Result<usize> {
    let seg = usize::from(segment_size);
    let cap = gso_payload_cap(peer);
    if slab.is_empty() || seg == 0 || slab.len() > cap {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let count = slab.len().div_ceil(seg);
    if count > honk_netstack::MAX_USO_TX {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    if *gso && count > 1 {
        let mut control = Control::<32>::default();
        let mut end = 0;
        control::segment(&mut control, &mut end, segment_size);
        if gso_sent(send_gso(&control.bytes[..end]), slab.len(), gso)? {
            return Ok(count);
        }
    }
    let mut slices = [&[][..]; MAX_SEND];
    let prefix = &mut slices[..count.min(MAX_SEND)];
    for (slot, part) in prefix.iter_mut().zip(slab.chunks(seg)) {
        *slot = part;
    }
    mmsg(socket, peer, prefix, &[])
}

pub(super) fn send_meta(
    socket: &(impl AsFd + ?Sized),
    meta: &UdpTxMeta,
    payloads: &[&[u8]],
    gso: &mut bool,
) -> io::Result<usize> {
    let mut c = Control::<FULL_CONTROL>::default();
    let n = control::encode(meta, &mut c)?;
    submit(
        socket,
        &meta.peer,
        payloads,
        gso,
        meta.gso_stride,
        &mut c,
        n,
    )
    .map(|(count, _)| count)
}

pub(super) fn receive<const N: usize>(
    socket: &(impl AsFd + ?Sized),
    buffers: &mut [Buffer],
    meta: &mut [UdpRxMeta],
) -> io::Result<usize> {
    assert!(!buffers.is_empty() && buffers.len() <= MAX_RECEIVE);
    let mut addresses: [SockAddrStorage; MAX_RECEIVE] =
        std::array::from_fn(|_| SockAddrStorage::zeroed());
    let mut extra: [Control<N>; MAX_RECEIVE] = std::array::from_fn(|_| Control::default());
    let mut iov = [libc::iovec {
        iov_base: ptr::null_mut(),
        iov_len: 0,
    }; MAX_RECEIVE];
    // SAFETY: empty message headers are valid; restore each output extent before reuse.
    let mut msgs: [libc::mmsghdr; MAX_RECEIVE] = unsafe { std::mem::zeroed() };
    for (i, b) in buffers.iter_mut().enumerate() {
        let m = &mut msgs[i].msg_hdr;
        let ctrl = if N == 0 {
            &mut b.control.bytes[..]
        } else {
            &mut extra[i].bytes[..]
        };
        iov[i] = libc::iovec {
            iov_base: b.data.as_mut_ptr().cast(),
            iov_len: b.data.len(),
        };
        m.msg_name = (&raw mut addresses[i]).cast();
        m.msg_namelen = addresses[i].size_of();
        m.msg_iov = &mut iov[i];
        m.msg_iovlen = 1;
        m.msg_control = ctrl.as_mut_ptr().cast();
        m.msg_controllen = ctrl.len() as _;
    }
    // SAFETY: every destination points into a distinct writable slab, name, or aligned control array.
    let n = syscall(|| unsafe {
        libc::recvmmsg(
            socket.as_fd().as_raw_fd(),
            msgs.as_mut_ptr(),
            buffers.len() as _,
            libc::MSG_DONTWAIT as _,
            ptr::null_mut(),
        ) as isize
    })?;
    if n == 0 {
        return Err(io::Error::other("empty nonblocking recvmmsg result"));
    }
    for (i, (b, mut address)) in buffers[..n].iter_mut().zip(addresses).enumerate() {
        let m = &msgs[i];
        let flags = m.msg_hdr.msg_flags;
        let reported = m.msg_len as usize;
        b.len = reported.min(b.data.len()) as u32;
        b.offset = 0;
        b.stride = None;
        b.invalid = (flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 || reported > b.data.len())
            .then_some("truncated_udp_datagram");
        if N != 0 {
            meta[i] = UdpRxMeta::default();
        }
        if b.invalid.is_none() {
            let bytes = if N == 0 {
                &b.control.bytes[..]
            } else {
                &extra[i].bytes[..]
            };
            #[cfg(target_env = "musl")]
            let len = m.msg_hdr.msg_controllen as usize;
            #[cfg(not(target_env = "musl"))]
            let len = m.msg_hdr.msg_controllen;
            let detail = if N == 0 { None } else { Some(&mut meta[i]) };
            match bytes
                .get(..len)
                .ok_or("malformed_udp_cmsg")
                .and_then(|bytes| control::decode(bytes, detail))
            {
                Ok(stride) => b.stride = stride,
                Err(e) => b.invalid = Some(e),
            }
        }
        // SAFETY: storage is aligned and initialized; validate family and exact length before decoding it.
        let family = unsafe { address.view_as::<libc::sockaddr_storage>().ss_family } as i32;
        let size = match family {
            libc::AF_INET => size_of::<libc::sockaddr_in>(),
            libc::AF_INET6 => size_of::<libc::sockaddr_in6>(),
            _ => 0,
        };
        if size == 0 || m.msg_hdr.msg_namelen as usize != size {
            b.invalid = Some("malformed_udp_peer");
        }
        if b.invalid.is_some() {
            b.peer = ([0; 4], 0).into();
            if N != 0 {
                meta[i] = UdpRxMeta::default();
            }
            continue;
        }
        // SAFETY: recvmmsg initialized an IP sockaddr of the validated family and length.
        let peer = unsafe { SockAddr::new(address, m.msg_hdr.msg_namelen) }
            .as_socket()
            .expect("validated IP peer");
        b.peer = match peer {
            std::net::SocketAddr::V6(v) => v
                .ip()
                .to_ipv4_mapped()
                .map_or(peer, |ip| (ip, v.port()).into()),
            _ => peer,
        };
        if N != 0 {
            meta[i].peer = b.peer;
            meta[i].gro_stride = b.stride;
        }
    }
    Ok(n)
}

#[cfg(test)]
mod tests;
