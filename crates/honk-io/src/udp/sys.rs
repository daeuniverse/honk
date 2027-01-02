//! All message pointers are scoped to one nonblocking syscall. The caller retains its epoll FD.

use super::{Buffer, MAX_RECEIVE, MAX_SEND, UdpRxMeta, UdpTxMeta};
use socket2::{SockAddr, SockAddrStorage, SockRef};
use std::{
    io,
    mem::{MaybeUninit, size_of_val},
    net::{IpAddr, SocketAddr},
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
        >= SCRATCH_BYTES + size_of::<honk_quota::MemoryReservation>() + 2 * size_of::<usize>()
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
    submitted_one(n, payload.len())
}

fn submitted_one(n: usize, expected: usize) -> io::Result<usize> {
    if n != expected {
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
    if let [payload] = payloads {
        if control.is_empty() {
            return send_one(socket, target, payload);
        }
        let n = sendmsg_one(socket, target, payload, control)?;
        return submitted_one(n, payload.len());
    }
    send_rows::<MAX_SEND, 1>(socket, Some((target, control)), payloads.len(), |i| {
        [payloads[i]]
    })
}

fn send_rows<'a, const R: usize, const N: usize>(
    socket: &(impl AsFd + ?Sized),
    target: Option<(&SockAddr, &[u8])>,
    count: usize,
    parts: impl Fn(usize) -> [&'a [u8]; N],
) -> io::Result<usize> {
    const { assert!(N > 0 && N <= 2 && R <= MAX_SEND / N) };
    if count == 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut msgs = [MaybeUninit::<libc::mmsghdr>::uninit(); R];
    let mut iov = [MaybeUninit::<[libc::iovec; N]>::uninit(); R];
    for (i, (msg, row)) in msgs[..count].iter_mut().zip(&mut iov).enumerate() {
        // SAFETY: zero is a valid empty header, including absent name and control.
        let m = &mut msg.write(unsafe { std::mem::zeroed() }).msg_hdr;
        m.msg_iov = row.write(parts(i).map(vector)).as_mut_ptr();
        m.msg_iovlen = N as _;
        if let Some((addr, control)) = target {
            destination(m, addr, control);
        }
    }
    let flags = libc::MSG_DONTWAIT | target.map_or(libc::MSG_NOSIGNAL, |_| 0);
    // SAFETY: only initialized rows are offered; all parts and optional control stay live.
    let n = syscall(|| unsafe {
        libc::sendmmsg(
            socket.as_fd().as_raw_fd(),
            msgs.as_mut_ptr().cast(),
            count as _,
            flags as _,
        ) as isize
    })?;
    // SAFETY: only initialized rows from the submitted prefix; the kernel only updates msg_len.
    assert!(n <= count);
    let msgs = unsafe { msgs[..n].assume_init_ref() };
    let rows = unsafe { iov[..n].assume_init_ref() };
    submitted(n, msgs, rows)
}

fn submitted<const N: usize>(
    n: usize,
    msgs: &[libc::mmsghdr],
    rows: &[[libc::iovec; N]],
) -> io::Result<usize> {
    if n == 0 {
        return Err(io::ErrorKind::WriteZero.into());
    }
    for (msg, row) in msgs[..n].iter().zip(rows) {
        if msg.msg_len as usize != row.iter().map(|v| v.iov_len).sum::<usize>() {
            return Err(io::Error::other("short UDP message in submitted prefix"));
        }
    }
    Ok(n)
}

impl super::BackendKind {
    /// Each connected datagram borrows one payload or a header and payload.
    pub fn send_connected<'a, const N: usize>(
        self,
        socket: &impl AsFd,
        count: usize,
        parts: impl Fn(usize) -> [&'a [u8]; N],
    ) -> io::Result<usize> {
        send_rows::<MAX_RECEIVE, N>(socket, None, count.min(MAX_RECEIVE), parts)
    }

    /// None marks a truncated slot in the returned prefix, not an empty datagram.
    pub fn receive_connected<'a>(
        self,
        socket: &impl AsFd,
        wires: impl Iterator<Item = &'a mut [u8]>,
        lengths: &mut [Option<usize>],
    ) -> io::Result<usize> {
        // SAFETY: zero headers request neither source addresses nor ancillary data.
        let mut msgs: [libc::mmsghdr; MAX_RECEIVE] = unsafe { std::mem::zeroed() };
        let mut iov = [vector(&[]); MAX_RECEIVE];
        let mut count = 0;
        for ((m, v), wire) in msgs.iter_mut().zip(&mut iov).zip(wires.take(lengths.len())) {
            v.iov_len = wire.len();
            v.iov_base = wire.as_mut_ptr().cast();
            m.msg_hdr.msg_iov = v;
            m.msg_hdr.msg_iovlen = 1;
            count += 1;
        }
        // SAFETY: each row borrows a distinct writable slice through this synchronous call.
        let n = unsafe { recv_rows(socket, msgs.as_mut_ptr(), count) }.and_then(nonempty)?;
        for i in 0..n {
            lengths[i] = received_len(&msgs[i], iov[i].iov_len);
        }
        Ok(n)
    }
}

fn received_len(m: &libc::mmsghdr, capacity: usize) -> Option<usize> {
    let n = m.msg_len as usize;
    (m.msg_hdr.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) == 0 && n <= capacity).then_some(n)
}

// SAFETY: the caller provides count initialized headers with disjoint live writable destinations.
unsafe fn recv_rows(
    socket: &(impl AsFd + ?Sized),
    msgs: *mut libc::mmsghdr,
    count: usize,
) -> io::Result<usize> {
    if count == 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // SAFETY: the same disjoint destinations remain live through every retry.
    let n = syscall(|| unsafe { recv_once(socket, msgs, count) })?;
    assert!(n <= count);
    Ok(n)
}

// SAFETY: the caller supplies count initialized, disjoint, writable rows.
unsafe fn recv_once(
    socket: &(impl AsFd + ?Sized),
    msgs: *mut libc::mmsghdr,
    count: usize,
) -> isize {
    // SAFETY: only the caller's initialized prefix is borrowed, with no timeout.
    unsafe {
        libc::recvmmsg(
            socket.as_fd().as_raw_fd(),
            msgs,
            count as _,
            libc::MSG_DONTWAIT as _,
            ptr::null_mut(),
        ) as isize
    }
}

fn nonempty(n: usize) -> io::Result<usize> {
    if n == 0 {
        return Err(io::Error::other("empty nonblocking recvmmsg result"));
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
        let (n, bytes) = super::gso_prefix(payloads, gso_payload_cap(target));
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

/// Send a single datagram from the bound port with only source/interface
/// selection. Returns the byte count, not the batch API's datagram count.
pub fn sendmsg_with_src(
    socket: &(impl AsFd + ?Sized),
    data: &[u8],
    src_ip: IpAddr,
    ifindex: u32,
    dst: SocketAddr,
) -> io::Result<usize> {
    let mut meta = UdpTxMeta::new(dst.into());
    meta.local_ip = Some(src_ip);
    meta.ifindex = ifindex;
    let mut control = Control::default();
    let n = control::encode(&meta, &mut control)?;
    sendmsg_one(socket, &meta.peer, data, &control.bytes[..n])
}

fn sendmsg_one(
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
        sendmsg_one(socket, peer, slab, control)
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
    if count > super::MAX_GSO_SEGMENTS {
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
    let mut iov = [vector(&[]); MAX_RECEIVE];
    // SAFETY: empty message headers are valid; restore each output extent before reuse.
    let mut msgs: [libc::mmsghdr; MAX_RECEIVE] = unsafe { std::mem::zeroed() };
    prepare_rx(buffers, &mut addresses, &mut iov, &mut msgs, &mut extra);
    // SAFETY: every destination points into a distinct writable slab, name, or aligned control array.
    let n = unsafe { recv_rows(socket, msgs.as_mut_ptr(), buffers.len()) }.and_then(nonempty)?;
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
        let reported = m.msg_len as usize;
        b.len = reported.min(b.data.len()) as u32;
        b.offset = 0;
        b.stride = None;
        b.invalid = received_len(m, b.data.len())
            .is_none()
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
            let len = control_len(&m.msg_hdr);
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
        let peer = sockaddr_to_std(address, m.msg_hdr.msg_namelen);
        if peer.is_none() {
            b.invalid = Some("malformed_udp_peer");
        }
        let Some(peer) = peer.filter(|_| b.invalid.is_none()) else {
            b.peer = ([0; 4], 0).into();
            if N != 0 {
                meta[i] = UdpRxMeta::default();
            }
            continue;
        };
        b.peer = match peer {
            SocketAddr::V6(v6) => v6
                .ip()
                .to_ipv4_mapped()
                .map_or(peer, |ip| (ip, v6.port()).into()),
            SocketAddr::V4(_) => peer,
        };
        if N != 0 {
            meta[i].peer = b.peer;
            meta[i].gro_stride = b.stride;
        }
    }
}

fn control_len(msg: &libc::msghdr) -> usize {
    #[cfg(target_env = "musl")]
    let len = msg.msg_controllen as usize;
    #[cfg(not(target_env = "musl"))]
    let len = msg.msg_controllen;
    len
}

fn sockaddr_to_std(address: &mut SockAddrStorage, len: libc::socklen_t) -> Option<SocketAddr> {
    // SAFETY: storage is aligned and initialized; validate family and exact length before decoding.
    let family = unsafe { address.view_as::<libc::sockaddr_storage>().ss_family } as i32;
    match (family, len as usize) {
        (libc::AF_INET, len) if len == size_of::<libc::sockaddr_in>() => {
            // SAFETY: family and length match `sockaddr_in`.
            let sin = unsafe { address.view_as::<libc::sockaddr_in>() };
            let ip = std::net::Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
            Some(SocketAddr::from((ip, u16::from_be(sin.sin_port))))
        }
        (libc::AF_INET6, len) if len == size_of::<libc::sockaddr_in6>() => {
            // SAFETY: family and length match `sockaddr_in6`.
            let sin6 = unsafe { address.view_as::<libc::sockaddr_in6>() };
            Some(SocketAddr::V6(std::net::SocketAddrV6::new(
                sin6.sin6_addr.s6_addr.into(),
                u16::from_be(sin6.sin6_port),
                sin6.sin6_flowinfo,
                sin6.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

/// Reusable receive storage. Lengths and flags describe only the returned prefix;
/// the caller must check truncation and bounds before using either byte range.
pub struct RecvRecord<const N: usize> {
    pub data: Vec<u8>,
    pub control: Control<N>,
    pub msg_len: u32,
    pub msg_flags: i32,
    pub msg_controllen: usize,
    pub name: SockAddrStorage,
    pub name_len: libc::socklen_t,
}

impl<const N: usize> RecvRecord<N> {
    pub fn new(capacity: usize) -> Self {
        Self {
            data: vec![0; capacity],
            control: Control::default(),
            msg_len: 0,
            msg_flags: 0,
            msg_controllen: 0,
            name: SockAddrStorage::zeroed(),
            name_len: 0,
        }
    }

    /// Preserve the kernel address family, including mapped IPv6 addresses.
    pub fn source(&mut self) -> Option<SocketAddr> {
        sockaddr_to_std(&mut self.name, self.name_len)
    }
}

/// Make one nonblocking receive attempt. Unlike the decoded paths, return
/// `Err(Interrupted)` without retrying and report a zero count verbatim.
/// A zero-byte datagram still occupies one record.
pub fn recv_records<const R: usize, const N: usize>(
    socket: &(impl AsFd + ?Sized),
    slots: &mut [RecvRecord<N>; R],
    limit: usize,
) -> io::Result<usize> {
    const { assert!(R > 0 && R <= MAX_RECEIVE) };
    if limit == 0 || limit > R {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut iov = [vector(&[]); R];
    // SAFETY: empty headers are valid; each offered row is filled exactly once.
    let mut msgs: [libc::mmsghdr; R] = unsafe { std::mem::zeroed() };
    for (slot, (v, msg)) in slots[..limit].iter_mut().zip(iov.iter_mut().zip(&mut msgs)) {
        let ctrl = &mut slot.control.bytes;
        prepare_record(msg, v, &mut slot.data, &mut slot.name, ctrl);
    }
    // SAFETY: all destinations are disjoint and live until this synchronous call
    // returns. Only scalar outputs escape the stack-local descriptors.
    let n = unsafe { recv_once(socket, msgs.as_mut_ptr(), limit) };
    let n = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;
    assert!(n <= limit);
    for (slot, msg) in slots[..n].iter_mut().zip(&msgs) {
        slot.msg_len = msg.msg_len;
        slot.name_len = msg.msg_hdr.msg_namelen;
        slot.msg_flags = msg.msg_hdr.msg_flags;
        slot.msg_controllen = control_len(&msg.msg_hdr);
    }
    Ok(n)
}

fn prepare_record(
    msg: &mut libc::mmsghdr,
    v: &mut libc::iovec,
    data: &mut [u8],
    addr: &mut SockAddrStorage,
    ctrl: &mut [u8],
) {
    v.iov_len = data.len();
    v.iov_base = data.as_mut_ptr().cast();
    let m = &mut msg.msg_hdr;
    m.msg_namelen = addr.size_of();
    m.msg_name = ptr::from_mut(addr).cast();
    m.msg_iov = v;
    m.msg_iovlen = 1;
    m.msg_controllen = ctrl.len() as _;
    m.msg_control = if ctrl.is_empty() {
        ptr::null_mut()
    } else {
        ctrl.as_mut_ptr().cast()
    };
    m.msg_flags = 0;
    msg.msg_len = 0;
}

fn prepare_rx<const N: usize>(
    buffers: &mut [Buffer],
    addresses: &mut [SockAddrStorage],
    iov: &mut [libc::iovec],
    msgs: &mut [libc::mmsghdr],
    extra: &mut [Control<N>],
) {
    let n = buffers.len();
    assert!(n > 0 && addresses.len() >= n && iov.len() >= n && msgs.len() >= n);
    // Disjoint iterators derive each destination once. Never reborrow a whole storage
    // slice while earlier slots' pointers are live (Stacked/Tree Borrows).
    let rows = buffers
        .iter_mut()
        .zip(addresses)
        .zip(iov.iter_mut().zip(msgs));
    let mut extra = extra.iter_mut();
    for ((b, addr), (v, msg)) in rows {
        let ctrl = if N == 0 {
            &mut b.control.bytes[..]
        } else {
            &mut extra.next().unwrap().bytes[..]
        };
        prepare_record(msg, v, &mut b.data, addr, ctrl);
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
    prepare_rx::<0>(buffers, addresses, iov, msgs, &mut []);
    let n = nonempty(recv(msgs.as_mut_ptr(), count)?)?;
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
        // Rust references alias those destinations while `recvmmsg` writes into them.
        unsafe { recv_rows(socket, msgs_ptr, count) }
    })
}

#[cfg(test)]
mod tests;
