//! All message pointers are scoped to one nonblocking syscall. The caller retains its epoll FD.

use super::{Buffer, MAX_RECEIVE, MAX_SEND, UdpRxMeta, UdpTxMeta};
use socket2::{SockAddr, SockAddrStorage, SockRef};
use std::{
    io,
    mem::{MaybeUninit, size_of_val},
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

pub(super) fn send_one(
    socket: &(impl AsFd + ?Sized),
    target: &SockAddr,
    payload: &[u8],
) -> io::Result<usize> {
    // SAFETY: payload and target outlive this synchronous nonblocking sendto call.
    let n = syscall(|| unsafe {
        libc::sendto(
            socket.as_fd().as_raw_fd(),
            payload.as_ptr().cast(),
            payload.len(),
            libc::MSG_DONTWAIT,
            target.as_ptr().cast(),
            target.len(),
        )
    })?;
    if n != payload.len() {
        return Err(io::Error::other("short UDP message in submitted prefix"));
    }
    Ok(1)
}

fn mmsg(
    socket: &(impl AsFd + ?Sized),
    target: &SockAddr,
    payloads: &[&[u8]],
    control: &[u8],
) -> io::Result<usize> {
    if payloads.len() == 1 && control.is_empty() {
        return send_one(socket, target, payloads[0]);
    }
    let count = payloads.len();
    // SAFETY: `MaybeUninit` arrays require no initialization; only `0..count` is initialized and passed.
    let mut msgs: [MaybeUninit<libc::mmsghdr>; MAX_SEND] =
        [const { MaybeUninit::uninit() }; MAX_SEND];
    let mut iov: [MaybeUninit<libc::iovec>; MAX_SEND] = [const { MaybeUninit::uninit() }; MAX_SEND];
    for i in 0..count {
        let v = iov[i].write(vector(payloads[i]));
        // SAFETY: zero is a valid empty `mmsghdr`.
        let m = msgs[i].write(unsafe { std::mem::zeroed() });
        m.msg_hdr.msg_iov = v;
        m.msg_hdr.msg_iovlen = 1;
        destination(&mut m.msg_hdr, target, control);
    }
    // SAFETY: `0..count` of `msgs` and `iov` are initialized; all referenced data outlives this call.
    let n = syscall(|| unsafe {
        libc::sendmmsg(
            socket.as_fd().as_raw_fd(),
            msgs.as_mut_ptr().cast(),
            count as _,
            libc::MSG_DONTWAIT as _,
        ) as isize
    })?;
    if n == 0 {
        return Err(io::ErrorKind::WriteZero.into());
    }
    for (m, b) in msgs[..n].iter().zip(payloads) {
        // SAFETY: `n <= count`, so `msgs[..n]` was initialized before the syscall.
        let m = unsafe { m.assume_init_ref() };
        if m.msg_len as usize != b.len() {
            return Err(io::Error::other("short UDP message in submitted prefix"));
        }
    }
    Ok(n)
}

fn segmented(
    socket: &(impl AsFd + ?Sized),
    target: &SockAddr,
    payloads: &[&[u8]],
    control: &[u8],
) -> io::Result<usize> {
    let count = payloads.len();
    let mut iov: [MaybeUninit<libc::iovec>; MAX_SEND] = [const { MaybeUninit::uninit() }; MAX_SEND];
    for (slot, p) in iov[..count].iter_mut().zip(payloads) {
        slot.write(vector(p));
    }
    // SAFETY: zero is an empty msghdr. All pointers refer to initialized, live storage for this call.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    destination(&mut msg, target, control);
    msg.msg_iov = iov.as_mut_ptr().cast();
    msg.msg_iovlen = count as _;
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
    if i32::from(target.family()) == libc::AF_INET
        || target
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

fn segmented_one(
    socket: &(impl AsFd + ?Sized),
    target: &SockAddr,
    payload: &[u8],
    control: &[u8],
) -> io::Result<usize> {
    let mut iov = vector(payload);
    // SAFETY: zero is an empty msghdr. All pointers refer to initialized, live storage for this call.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    destination(&mut msg, target, control);
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    // SAFETY: sendmsg borrows this immutable slab; the kernel never retains pointers past return.
    syscall(|| unsafe { libc::sendmsg(socket.as_fd().as_raw_fd(), &msg, libc::MSG_DONTWAIT) })
}

pub(super) fn send_segmented(
    socket: &(impl AsFd + ?Sized),
    peer: &SockAddr,
    slab: &[u8],
    segment_size: u16,
    gso: &mut bool,
) -> io::Result<usize> {
    send_segmented_with(socket, peer, slab, segment_size, gso, |control| {
        segmented_one(socket, peer, slab, control)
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
    if count == 1 {
        return send_one(socket, peer, slab);
    }
    if *gso {
        let mut control = Control::<32>::default();
        let mut end = 0;
        control::segment(&mut control, &mut end, segment_size);
        if gso_sent(send_gso(&control.bytes[..end]), slab.len(), gso)? {
            return Ok(count);
        }
    }
    let batch = count.min(MAX_SEND);
    let mut slices: [MaybeUninit<&[u8]>; MAX_SEND] = [const { MaybeUninit::uninit() }; MAX_SEND];
    for (slot, part) in slices[..batch].iter_mut().zip(slab.chunks(seg)) {
        slot.write(part);
    }
    // SAFETY: `slices[..batch]` was initialized above.
    let prefix = unsafe { std::slice::from_raw_parts(slices.as_ptr().cast::<&[u8]>(), batch) };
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
    decode_received::<N>(
        &mut buffers[..n],
        &msgs[..n],
        &mut addresses[..n],
        &extra[..n],
        meta,
    );
    Ok(n)
}

#[inline]
fn decode_received<const N: usize>(
    buffers: &mut [Buffer],
    msgs: &[libc::mmsghdr],
    addresses: &mut [SockAddrStorage],
    extra: &[Control<N>],
    meta: &mut [UdpRxMeta],
) {
    for i in 0..buffers.len() {
        let b = &mut buffers[i];
        let m = &msgs[i];
        let address = &mut addresses[i];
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
            if len != 0 {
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
        }
        // SAFETY: storage is aligned and initialized; validate family and exact length before decoding it.
        let family = unsafe { address.view_as::<libc::sockaddr_storage>().ss_family } as i32;
        let peer = match (family, m.msg_hdr.msg_namelen as usize) {
            (libc::AF_INET, len) if len == size_of::<libc::sockaddr_in>() => {
                // SAFETY: family and length match `sockaddr_in`.
                let sin = unsafe { address.view_as::<libc::sockaddr_in>() };
                let ip = std::net::Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
                let port = u16::from_be(sin.sin_port);
                Some(std::net::SocketAddr::from((ip, port)))
            }
            (libc::AF_INET6, len) if len == size_of::<libc::sockaddr_in6>() => {
                // SAFETY: family and length match `sockaddr_in6`.
                let sin6 = unsafe { address.view_as::<libc::sockaddr_in6>() };
                let ip = std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                let port = u16::from_be(sin6.sin6_port);
                Some(ip.to_ipv4_mapped().map_or_else(
                    || {
                        std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
                            ip,
                            port,
                            sin6.sin6_flowinfo,
                            sin6.sin6_scope_id,
                        ))
                    },
                    |v4| std::net::SocketAddr::from((v4, port)),
                ))
            }
            _ => None,
        };
        let Some(peer) = peer else {
            b.invalid = Some("malformed_udp_peer");
            b.peer = ([0; 4], 0).into();
            if N != 0 {
                meta[i] = UdpRxMeta::default();
            }
            continue;
        };
        if b.invalid.is_some() {
            b.peer = ([0; 4], 0).into();
            if N != 0 {
                meta[i] = UdpRxMeta::default();
            }
            continue;
        }
        b.peer = peer;
        if N != 0 {
            meta[i].peer = b.peer;
            meta[i].gro_stride = b.stride;
        }
    }
}

pub(super) fn receive_batch_with(
    buffers: &mut [Buffer],
    addresses: &mut [SockAddrStorage],
    iov: &mut [libc::iovec],
    msgs: &mut [libc::mmsghdr],
    recv: impl FnOnce(*mut libc::mmsghdr, usize) -> io::Result<usize>,
) -> io::Result<usize> {
    let count = buffers.len();
    assert!(count > 0 && addresses.len() >= count && iov.len() >= count && msgs.len() >= count);
    let addr_len = addresses[0].size_of();
    let ctrl_len = buffers[0].control.bytes.len();
    let buffers_ptr = buffers.as_mut_ptr();
    let addresses_ptr = addresses.as_mut_ptr();
    let iov_ptr = iov.as_mut_ptr();
    let msgs_ptr = msgs.as_mut_ptr();
    for i in 0..count {
        // SAFETY: `i < count` is within bounds of all four disjoint `&mut` slices. Deriving all
        // element pointers from the slice base pointers avoids creating intermediate slice borrows
        // that would invalidate earlier slots' pointers under Stacked/Tree Borrows; no Rust
        // references to `buffers`, `addresses`, `iov`, or `msgs` are formed again until `recv`
        // returns.
        unsafe {
            let b = buffers_ptr.add(i);
            let data = &mut (*b).data;
            let data_len = data.len();
            let data_ptr = data.as_mut_ptr();
            let ctrl_ptr = (&raw mut (*b).control.bytes).cast::<libc::c_void>();
            let addr_ptr = addresses_ptr.add(i).cast::<libc::c_void>();
            let iov_slot = iov_ptr.add(i);
            let msg_slot = msgs_ptr.add(i);

            (*iov_slot).iov_base = data_ptr.cast();
            (*iov_slot).iov_len = data_len;

            let m = &raw mut (*msg_slot).msg_hdr;
            (*m).msg_name = addr_ptr;
            (*m).msg_namelen = addr_len;
            (*m).msg_iov = iov_slot;
            (*m).msg_iovlen = 1;
            (*m).msg_control = ctrl_ptr;
            (*m).msg_controllen = ctrl_len as _;
            (*m).msg_flags = 0;
            (*msg_slot).msg_len = 0;
        }
    }
    let n = recv(msgs_ptr, count)?;
    if n == 0 {
        return Err(io::Error::other("empty nonblocking recvmmsg result"));
    }
    assert!(n <= count);
    decode_received::<0>(
        &mut buffers[..n],
        &msgs[..n],
        &mut addresses[..n],
        &[],
        &mut [],
    );
    Ok(n)
}

pub(super) fn receive_batch(
    socket: &(impl AsFd + ?Sized),
    buffers: &mut [Buffer],
    addresses: &mut [SockAddrStorage],
    iov: &mut [libc::iovec],
    msgs: &mut [libc::mmsghdr],
) -> io::Result<usize> {
    receive_batch_with(buffers, addresses, iov, msgs, |msgs_ptr, count| {
        // SAFETY: `receive_batch_with` freshly derived every `msg_name`, `msg_iov`, `iov_base`,
        // and `msg_control` pointer from the active `&mut` slice arguments for `0..count`, and no
        // Rust references alias those regions while `recvmmsg` writes into them.
        syscall(|| unsafe {
            libc::recvmmsg(
                socket.as_fd().as_raw_fd(),
                msgs_ptr,
                count as _,
                libc::MSG_DONTWAIT as _,
                ptr::null_mut(),
            ) as isize
        })
    })
}

#[cfg(test)]
mod tests;
