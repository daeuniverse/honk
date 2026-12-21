//! Nonblocking wire I/O on an already connected socket. Framing stays with the protocol.

use super::DatagramSlot;
#[cfg(any(target_os = "linux", target_os = "android"))]
use super::MAX_NATIVE_DATAGRAMS as CAP;
use crate::util::retry_interrupted;
use socket2::{MaybeUninitSlice, SockRef};
use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::ops::Range;
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;

pub(super) fn send<'a, const N: usize>(
    socket: &UdpSocket,
    count: usize,
    parts: impl Fn(usize) -> [&'a [u8]; N],
) -> io::Result<usize> {
    debug_assert!(count != 0);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if count > 1 {
        use std::os::fd::AsRawFd;
        let len = count.min(CAP);
        // SAFETY: zero is an empty message. Linux sees only the initialized prefix.
        let mut msgs: [libc::mmsghdr; CAP] = unsafe { std::mem::zeroed() };
        let mut iov = [[libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        }; N]; CAP];
        for (i, (msg, row)) in msgs[..len].iter_mut().zip(&mut iov).enumerate() {
            *row = parts(i).map(|part| libc::iovec {
                iov_base: part.as_ptr().cast_mut().cast(),
                iov_len: part.len(),
            });
            msg.msg_hdr.msg_iov = row.as_mut_ptr();
            msg.msg_hdr.msg_iovlen = N as _;
        }
        // SAFETY: socket, descriptors and all borrowed parts stay live through the syscall.
        let n = crate::util::datagram_syscall(|| unsafe {
            libc::sendmmsg(
                socket.as_raw_fd(),
                msgs.as_mut_ptr(),
                len as _,
                (libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) as _,
            ) as isize
        })?;
        return if n == 0 {
            Err(io::ErrorKind::WriteZero.into())
        } else {
            Ok(n)
        };
    }
    let iov = parts(0).map(IoSlice::new);
    let sent = retry_interrupted(|| SockRef::from(socket).send_vectored(&iov))?;
    if sent != iov.iter().map(|p| p.len()).sum::<usize>() {
        return Err(io::Error::other("short UDP datagram send"));
    }
    Ok(1)
}

pub(super) fn recv_one(socket: &UdpSocket, wire: &mut [u8]) -> io::Result<Option<usize>> {
    let mut buf = ReadBuf::new(wire);
    // SAFETY: recv_vectored writes only initialized bytes and cannot uninitialize the slot.
    let mut dst = [MaybeUninitSlice::new(unsafe { buf.unfilled_mut() })];
    let (n, flags) = retry_interrupted(|| SockRef::from(socket).recv_vectored(&mut dst))?;
    Ok((!flags.is_truncated()).then_some(n))
}

pub(super) fn receive(
    socket: &UdpSocket,
    slots: &mut [DatagramSlot],
    mut decode: impl FnMut(&mut [u8]) -> io::Result<Option<(Range<usize>, SocketAddr)>>,
) -> io::Result<usize> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if slots.len() > 1 {
        use std::os::fd::AsRawFd;
        let len = slots.len().min(CAP);
        // SAFETY: each initialized descriptor borrows a distinct writable wire slot.
        let mut msgs: [libc::mmsghdr; CAP] = unsafe { std::mem::zeroed() };
        let mut iov = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        }; CAP];
        for ((msg, vec), slot) in msgs[..len].iter_mut().zip(&mut iov).zip(&mut *slots) {
            *vec = libc::iovec {
                iov_base: slot.wire.as_mut_ptr().cast(),
                iov_len: slot.wire.len(),
            };
            msg.msg_hdr.msg_iov = vec;
            msg.msg_hdr.msg_iovlen = 1;
        }
        // SAFETY: all pointers remain valid until recvmmsg returns; no timeout or control buffers.
        let n = crate::util::datagram_syscall(|| unsafe {
            libc::recvmmsg(
                socket.as_raw_fd(),
                msgs.as_mut_ptr(),
                len as _,
                libc::MSG_DONTWAIT as _,
                std::ptr::null_mut(),
            ) as isize
        })?;
        if n == 0 {
            return Err(io::Error::other("empty nonblocking recvmmsg result"));
        }
        for (slot, msg) in slots.iter_mut().zip(&msgs[..n]) {
            slot.packet = if msg.msg_hdr.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
                Ok(None)
            } else {
                decode(&mut slot.wire[..msg.msg_len as usize])
            };
        }
        return Ok(n);
    }
    let slot = &mut slots[0];
    slot.packet = match recv_one(socket, &mut slot.wire)? {
        Some(n) => decode(&mut slot.wire[..n]),
        None => Ok(None),
    };
    Ok(1)
}

pub(super) fn poll_readable<T>(
    socket: &UdpSocket,
    cx: &mut std::task::Context<'_>,
    before: &impl Fn(&mut std::task::Context<'_>) -> io::Result<()>,
    mut read: impl FnMut() -> io::Result<T>,
) -> std::task::Poll<io::Result<T>> {
    loop {
        before(cx)?;
        std::task::ready!(socket.poll_recv_ready(cx))?;
        match socket.try_io(tokio::io::Interest::READABLE, &mut read) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            result => return std::task::Poll::Ready(result),
        }
    }
}

pub(super) fn receive_packets<'a>(
    socket: &'a UdpSocket,
    scratch: &'a tokio::sync::Mutex<Option<Box<[u8]>>>,
    slots: super::PacketSlots<'a>,
    before: impl Fn(&mut std::task::Context<'_>) -> io::Result<()> + Send + Sync + 'a,
    mut decode: impl FnMut(&mut [u8]) -> io::Result<Option<(Range<usize>, SocketAddr)>> + Send + 'a,
    short: impl Fn() -> io::Result<()> + Send + 'a,
) -> super::RecvUdpFuture<'a> {
    super::RecvUdpFuture::new(async move {
        let out = match slots {
            super::PacketSlots::Batch(slots) => {
                if slots.is_empty() {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                return std::future::poll_fn(|cx| {
                    poll_readable(socket, cx, &before, || receive(socket, slots, &mut decode))
                })
                .await
                .map(|n| (n, None));
            }
            super::PacketSlots::One(out) => out,
        };
        let mut guard;
        let (wire, mut out) = if out.len() < 1 << 16 {
            guard = scratch.lock().await;
            (
                guard
                    .get_or_insert_with(|| vec![0; 1 << 16].into_boxed_slice())
                    .as_mut(),
                Some(out),
            )
        } else {
            (out, None)
        };
        loop {
            let packet = std::future::poll_fn(|cx| {
                poll_readable(socket, cx, &before, || match recv_one(socket, wire)? {
                    Some(n) => decode(&mut wire[..n]),
                    None => Ok(None),
                })
            })
            .await?;
            let Some((range, peer)) = packet else {
                continue;
            };
            let n = range.len();
            if let Some(out) = out.as_deref_mut() {
                let Some(dst) = out.get_mut(..n) else {
                    short()?;
                    continue;
                };
                dst.copy_from_slice(&wire[range]);
            } else {
                wire.copy_within(range, 0);
            }
            return Ok((1, Some((n, peer))));
        }
    })
}

pub(super) fn backlog(socket: &UdpSocket) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let mut probe = [std::mem::MaybeUninit::uninit()];
        socket
            .try_io(tokio::io::Interest::READABLE, || {
                SockRef::from(socket).peek(&mut probe)
            })
            .is_ok()
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = socket;
        false
    }
}
