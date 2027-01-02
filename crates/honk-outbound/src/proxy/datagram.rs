//! Nonblocking wire I/O on an already connected socket. Framing stays with the protocol.

use super::DatagramSlot;
#[cfg(any(target_os = "linux", target_os = "android"))]
use super::MAX_NATIVE_DATAGRAMS as CAP;
use crate::util::{self, retry_interrupted};
use socket2::{MaybeUninitSlice, SockRef};
use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::ops::Range;
use std::task::{Context, Poll, ready};
use tokio::io::{Interest, ReadBuf};
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) type UdpSocket = tokio::io::unix::AsyncFd<std::net::UdpSocket>;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) use std::net::UdpSocket as Raw;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(super) use tokio::net::{UdpSocket, UdpSocket as Raw};

pub(super) fn register(socket: std::net::UdpSocket) -> io::Result<UdpSocket> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[expect(
        deprecated,
        reason = "owned std UDP socket has a stable descriptor for its entire registration"
    )]
    return UdpSocket::new(socket);
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    UdpSocket::from_std(socket)
}

pub(super) type Bound = (std::net::UdpSocket, crate::util::SocketAdmission);
pub(super) async fn bind(peer: SocketAddr, epoch: crate::util::NetworkEpoch) -> io::Result<Bound> {
    epoch.check()?;
    let bind = if peer.is_ipv4() {
        ([0; 4], 0).into()
    } else {
        ([0u16; 8], 0).into()
    };
    let pair =
        util::marked_udp_socket_with_mark(bind, Some(peer.ip()), util::bypass_mark()).await?;
    epoch.check()?;
    Ok(pair)
}

pub(super) fn poll_send(
    socket: &UdpSocket,
    cx: &mut Context<'_>,
    mut send: impl FnMut(&Raw) -> io::Result<usize>,
) -> Poll<Result<usize, super::BatchSendError>> {
    loop {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let result = match ready!(socket.poll_write_ready(cx))?.try_io(|fd| send(fd.get_ref())) {
            Ok(r) => r,
            Err(_) => continue,
        };
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let result = {
            ready!(socket.poll_send_ready(cx))?;
            match socket.try_io(Interest::WRITABLE, || send(socket)) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                r => r,
            }
        };
        return Poll::Ready(result.map_err(|e| super::send_size_refusal(e).into()));
    }
}

thread_local! {
    // Frames are borrowed only for one nonblocking syscall, never while waiting for the socket.
    pub(super) static TX_WIRE: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
thread_local! {
    pub(super) static REFUSE_GSO: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn segmented(
    socket: &Raw,
    peer: SocketAddr,
    slab: &[u8],
    stride: usize,
    refused: &std::sync::atomic::AtomicBool,
) -> io::Result<usize> {
    let io = honk_io::BackendKind::Epoll;
    let peer = peer.into();
    let stride = stride as u16;
    let mut gso = true;
    let send = |gso: &mut bool| {
        #[cfg(test)]
        if let Some(n) = REFUSE_GSO.get() {
            REFUSE_GSO.set(Some(n + 1));
            let errno = libc::EOPNOTSUPP;
            return io.send_segmented_with_error(socket, &peer, slab, stride, gso, errno);
        }
        io.send_segmented(socket, &peer, slab, stride, gso)
    };
    let result = send(&mut gso);
    // A concurrent success must not undo a refusal, even if fallback blocked.
    if !gso {
        refused.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    result
}

pub(super) fn send<'a, const N: usize>(
    socket: &Raw,
    count: usize,
    parts: impl Fn(usize) -> [&'a [u8]; N],
) -> io::Result<usize> {
    if count == 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if count > 1 {
        return honk_io::udp::BackendKind::Epoll.send_connected(socket, count.min(CAP), parts);
    }
    let iov = parts(0).map(IoSlice::new);
    let sent = retry_interrupted(|| SockRef::from(socket).send_vectored(&iov))?;
    if sent != iov.iter().map(|p| p.len()).sum::<usize>() {
        return Err(io::Error::other("short UDP datagram send"));
    }
    Ok(1)
}

fn recv_one(socket: &UdpSocket, wire: &mut [u8]) -> io::Result<Option<usize>> {
    let mut buf = ReadBuf::new(wire);
    // SAFETY: recv_vectored writes only initialized bytes and cannot uninitialize the slot.
    let mut dst = [MaybeUninitSlice::new(unsafe { buf.unfilled_mut() })];
    let (n, flags) = retry_interrupted(|| SockRef::from(socket).recv_vectored(&mut dst))?;
    Ok((!flags.is_truncated()).then_some(n))
}

fn receive(
    socket: &UdpSocket,
    slots: &mut [DatagramSlot],
    mut decode: impl FnMut(&mut [u8]) -> io::Result<Option<(Range<usize>, SocketAddr)>>,
) -> io::Result<usize> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if slots.len() > 1 {
        let mut lengths = [None; CAP];
        let wires = slots.iter_mut().map(|s| s.wire.as_mut());
        let n = honk_io::udp::BackendKind::Epoll.receive_connected(socket, wires, &mut lengths)?;
        for (slot, len) in slots[..n].iter_mut().zip(lengths) {
            slot.packet = len.map_or(Ok(None), |n| decode(&mut slot.wire[..n]));
        }
        return Ok(n);
    }
    let slot = slots.first_mut().ok_or(io::ErrorKind::InvalidInput)?;
    slot.packet = match recv_one(socket, &mut slot.wire)? {
        Some(n) => decode(&mut slot.wire[..n]),
        None => Ok(None),
    };
    Ok(1)
}

// Keep the combined waiter in the caller's 288-byte inline operation. A nested async
// helper would retain another set of captures alongside the scalar scratch lease.
macro_rules! readable {
    ($socket:expr, $before:expr, $read:expr) => {{
        use tokio::io::Interest;
        loop {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            {
                // poll_read_ready alone misses an isolated EPOLLERR after a short vector.
                let mut waiter = std::pin::pin!($socket.ready(Interest::READABLE | Interest::ERROR));
                let mut guard = std::future::poll_fn(|cx| {
                    let check: std::io::Result<()> = ($before)(&mut *cx);
                    check?;
                    std::future::Future::poll(waiter.as_mut(),cx)
                }).await?;
                let Ok(result) = guard.try_io(|_| ($read)()) else {continue};
                // Positive prefixes can defer sk_err. WouldBlock clears the sampled event in try_io.
                if result.is_err() {guard.clear_ready_matching(tokio::io::Ready::ERROR);}
                let (value,drained) = result?;
                if drained && !guard.ready().is_error() {
                    guard.clear_ready_matching(tokio::io::Ready::READABLE);
                }
                break value;
            }
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            {
                std::future::poll_fn(|cx| { ($before)(cx)?; $socket.poll_recv_ready(cx) }).await?;
                match $socket.try_io(Interest::READABLE,$read) {
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                    result => break result?.0,
                }
            }
        }
    }};
}
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) use readable;

pub(super) fn receive_batch<'a, D>(
    socket: &'a UdpSocket,
    scratch: &'a tokio::sync::Mutex<Option<Box<[u8]>>>,
    slots: super::PacketSlots<'a>,
    before: impl Fn(&mut Context<'_>) -> io::Result<()> + Send + Sync + 'a,
    decoder: impl Fn() -> D + Send + Sync + 'a,
    full: impl Fn(bool) + Send + 'a,
    short: Option<&'static str>,
) -> super::RecvUdpFuture<'a>
where
    D: FnMut(&mut [u8]) -> io::Result<Option<(Range<usize>, SocketAddr)>>,
{
    use super::{PacketSlots, RecvUdpFuture};
    let out = match slots {
        PacketSlots::One(out) => out,
        PacketSlots::Batch([]) => {
            return RecvUdpFuture::new(async { Err(io::ErrorKind::InvalidInput.into()) });
        }
        PacketSlots::Batch(slots) => {
            return RecvUdpFuture::new(async move {
                let mut read = move || {
                    let requested = slots.len().min(super::MAX_NATIVE_DATAGRAMS);
                    let n = receive(socket, slots, decoder())?;
                    full(n == slots.len());
                    Ok::<_, io::Error>(((n, None), requested > 1 && n < requested))
                };
                Ok(readable!(socket, before, &mut read))
            });
        }
    };
    RecvUdpFuture::new(async move {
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
            let packet = readable!(socket, before, || match recv_one(socket, wire)? {
                Some(n) => decoder()(&mut wire[..n]).map(|p| (p, false)),
                None => Ok((None, false)),
            });
            let Some((range, peer)) = packet else {
                continue;
            };
            let n = range.len();
            if let Some(out) = out.as_deref_mut() {
                let Some(dst) = out.get_mut(..n) else {
                    if let Some(msg) = short {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, msg));
                    }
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

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn pending(socket: &UdpSocket) -> bool {
    socket
        .try_io(Interest::READABLE, |s| {
            SockRef::from(s).peek(&mut [std::mem::MaybeUninit::uninit()])
        })
        .is_ok()
}
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(super) use backlog as pending;

pub(super) fn backlog(socket: &tokio::net::UdpSocket) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    return socket
        .try_io(Interest::READABLE, || {
            SockRef::from(socket).peek(&mut [std::mem::MaybeUninit::uninit()])
        })
        .is_ok();
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = socket;
        false
    }
}
