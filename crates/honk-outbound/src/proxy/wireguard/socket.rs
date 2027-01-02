//! Marked outer UDP socket with batched receive and segmented ciphertext runs.

use std::io;
use std::net::SocketAddr;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use honk_io::udp::MAX_GSO_SEGMENTS;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) use honk_io::udp::ReceiveBatch;
#[cfg(any(target_os = "linux", target_os = "android"))]
use honk_io::udp::{BackendKind, MAX_SEND};
use parking_lot::Mutex;
#[cfg(any(target_os = "linux", target_os = "android"))]
use socket2::SockAddr;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::net::UdpSocket;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
use tokio::net::UdpSocket;

/// Messages per `recvmmsg`; with GRO each may carry up to 64 datagrams.
pub(super) const RX_MSGS: usize = 16;
const MAX_GSO_BYTES: usize = 65_000;
/// A stuck socket drops the batch instead of freezing the driver: this is UDP.
const WRITABLE_TIMEOUT: Duration = Duration::from_secs(5);
const DROP_LOG_INTERVAL: Duration = Duration::from_secs(30);

/// Copyable outer-send abandonment error preserving raw OS error codes (e.g. `EMFILE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct FlushError {
    kind: io::ErrorKind,
    raw_os_error: Option<i32>,
}

impl FlushError {
    pub(super) const OTHER: Self = Self {
        kind: io::ErrorKind::Other,
        raw_os_error: None,
    };

    pub(super) fn from_io(err: &io::Error) -> Self {
        Self {
            kind: err.kind(),
            raw_os_error: err.raw_os_error(),
        }
    }

    pub(super) fn to_io(self) -> io::Error {
        match self.raw_os_error {
            Some(code) => io::Error::from_raw_os_error(code),
            None => io::Error::from(self.kind),
        }
    }
}

/// Result of handing one packed `OutBuf` to `OuterUdp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum SendOutcome {
    /// Each packet was offered, including any individual kernel rejection.
    Completed,
    /// Never report an abandoned suffix as sent, even after a later batch succeeds.
    Partial {
        aborted: Vec<(usize, usize, FlushError)>,
    },
}

/// Position in the immutable in-flight slab. A spurious writable edge must not
/// extend the deadline; only advancing to another packet clears it.
#[derive(Default)]
pub(super) struct SendCursor {
    next: usize,
    offset: usize,
    // Do not slide the next sendmmsg packet into a partially accepted batch.
    end: usize,
    pub(super) deadline: Option<Instant>,
}

impl SendCursor {
    pub(super) fn abandon(&self, end: usize, error: &io::Error) -> SendOutcome {
        SendOutcome::Partial {
            aborted: vec![(self.next, end, FlushError::from_io(error))],
        }
    }
}

pub(super) struct OuterUdp {
    pub(super) socket: UdpSocket,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    backend: BackendKind,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    gso: AtomicBool,
    v6: bool,
    drop_log: DropLog,
}

/// Cached wire destination for the tunnel's outer peer, avoiding per-batch `SockAddr` conversion.
pub(super) struct PeerTarget {
    raw: SocketAddr,
    dst: SocketAddr,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    sockaddr: SockAddr,
}

impl PeerTarget {
    pub(super) fn new(raw: SocketAddr, v6: bool) -> Self {
        let dst = map_dst(raw, v6);
        Self {
            raw,
            dst,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            sockaddr: SockAddr::from(dst),
        }
    }

    #[inline]
    pub(super) fn update(&mut self, raw: SocketAddr, v6: bool) {
        if self.raw != raw {
            *self = Self::new(raw, v6);
        }
    }
}

#[inline]
fn map_dst(dst: SocketAddr, v6: bool) -> SocketAddr {
    // A dual-stack socket addresses IPv4 peers by their mapped address.
    match dst {
        SocketAddr::V4(v4) if v6 => SocketAddr::new(v4.ip().to_ipv6_mapped().into(), v4.port()),
        dst => dst,
    }
}

/// Persistent send errors drop every run; log the first and then at most once per interval.
#[derive(Default)]
struct DropLog {
    /// When the last line was logged, and how many drops it has hidden since.
    state: Mutex<(Option<Instant>, u64)>,
}

impl DropLog {
    /// `Some(hidden drops)` when this drop should be logged.
    fn admit(&self, now: Instant) -> Option<u64> {
        let mut state = self.state.lock();
        match state.0 {
            Some(at) if now.duration_since(at) < DROP_LOG_INTERVAL => {
                state.1 += 1;
                None
            }
            _ => {
                state.0 = Some(now);
                Some(std::mem::take(&mut state.1))
            }
        }
    }
}

/// The reactor lends its scratch for exactly one turn.
pub(super) struct RxBatch<'a> {
    pub(super) inner: &'a mut ReceiveBatch,
    #[cfg(test)]
    staged: Option<StagedRx>,
}

impl<'a> RxBatch<'a> {
    pub(super) fn new(inner: &'a mut ReceiveBatch) -> Self {
        Self {
            inner,
            #[cfg(test)]
            staged: None,
        }
    }

    #[inline]
    pub(super) fn single_segment_mut(&mut self, index: usize) -> Option<(SocketAddr, &mut [u8])> {
        #[cfg(test)]
        if let Some(batch) = &mut self.staged {
            let (peer, data) = &mut batch.plain[index.checked_sub(1)?];
            return Some((*peer, data));
        }
        self.inner.single_segment_mut(index)
    }

    #[inline]
    pub(super) fn buffer_segments_mut(
        &mut self,
        index: usize,
    ) -> (SocketAddr, impl Iterator<Item = &mut [u8]>) {
        #[cfg(test)]
        {
            let (peer, segments) = self.inner.buffer_segments_mut(index);
            let staged = self.staged.as_mut();
            let live = staged.is_none();
            let prefix = staged
                .into_iter()
                .flat_map(|batch| batch.fillers.chunks_mut(96));
            (peer, prefix.chain(segments.filter(move |_| live)))
        }
        #[cfg(not(test))]
        self.inner.buffer_segments_mut(index)
    }
}

/// Largest receive queue requested, in accounted bytes (the kernel reports and enforces twice
/// that). `SO_RCVBUFFORCE` ignores `rmem_max`, so unauthenticated junk could otherwise pin that
/// much kernel memory per tunnel, and a queue that never drops is a queue that delays: at 5 Gbit/s
/// 128 MiB is ~150 ms of standing latency for every flow. 200 concurrent 16 MiB downloads lost
/// 0–0.6 % of their datagrams at this size (1.4–2.4 % at the 8 MiB the marked socket starts
/// with), against 0 % and 200+ ms at 128 MiB and above.
const RCVBUF_CAP: usize = 64 << 20;

#[cfg(any(target_os = "linux", target_os = "android"))]
fn force_rcvbuf(socket: &std::net::UdpSocket, request: usize) -> bool {
    let value = libc::c_int::try_from(request).unwrap_or(libc::c_int::MAX);
    // SAFETY: `SO_RCVBUFFORCE` reads one `c_int` from a pointer valid for the call, on a socket
    // this function borrows.
    let result = unsafe {
        libc::setsockopt(
            std::os::fd::AsRawFd::as_raw_fd(socket),
            libc::SOL_SOCKET,
            libc::SO_RCVBUFFORCE,
            (&raw const value).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    result == 0
}

/// Grows the receive queue to hold `request` accounted bytes. One socket carries every flow of the
/// tunnel, so the queue must absorb what all their receive windows put in flight while the owner
/// is busy; every drop is a loss signal to a random flow and a lost SYN costs a second.
/// `SO_RCVBUFFORCE` needs `CAP_NET_ADMIN`; without it the plain option is clamped to `rmem_max`.
/// Returns the effective size.
fn grow_rcvbuf(socket: &std::net::UdpSocket, request: usize) -> usize {
    let sock = socket2::SockRef::from(socket);
    let effective = sock.recv_buffer_size().unwrap_or(0);
    // Never shrinks: a smaller request than the current size is left alone.
    if effective >= request.saturating_mul(2) {
        return effective;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let forced = force_rcvbuf(socket, request);
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let forced = false;
    if !forced {
        let _ = sock.set_recv_buffer_size(request);
    }
    let effective = sock.recv_buffer_size().unwrap_or(0);
    tracing::debug!(request, effective, forced, "WireGuard outer receive buffer");
    effective
}

impl OuterUdp {
    /// Prefer IPv6 when available, requesting dual-stack for mixed candidates.
    /// An IPv6 setup failure other than protector refusal can fall back to IPv4.
    /// The receive queue is requested at `rcvbuf` bytes, at most [`RCVBUF_CAP`].
    pub(super) async fn bind(candidates: &[SocketAddr], rcvbuf: usize) -> io::Result<Self> {
        let v6_any = SocketAddr::from(([0u16; 8], 0));
        let v4_any = SocketAddr::from(([0, 0, 0, 0], 0));
        let v6_socket = if candidates.iter().any(SocketAddr::is_ipv6) {
            let dual_stack = candidates.iter().any(SocketAddr::is_ipv4);
            match crate::util::marked_udp_socket_with_dual_stack(v6_any, dual_stack).await {
                Ok(socket) => Some(socket),
                Err(error) if crate::util::socket_protection_terminal(&error) => return Err(error),
                Err(_) => None,
            }
        } else {
            None
        };
        let (std_socket, v6) = match v6_socket {
            Some(socket) => (socket, true),
            None => (crate::util::marked_udp_socket(v4_any).await?, false),
        };
        std_socket.set_nonblocking(true)?;
        grow_rcvbuf(&std_socket, rcvbuf.min(RCVBUF_CAP));
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let _ = BackendKind::Epoll.enable_gro(&std_socket);
        Ok(Self {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            socket: std_socket,
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            socket: UdpSocket::from_std(std_socket)?,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            backend: BackendKind::Epoll,
            #[cfg(any(target_os = "linux", target_os = "android"))]
            gso: AtomicBool::new(true),
            v6,
            drop_log: DropLog::default(),
        })
    }

    pub(super) fn is_v6(&self) -> bool {
        self.v6
    }

    pub(super) fn send_all_target(
        &self,
        peer: &PeerTarget,
        buf: &[u8],
        lens: &[u32],
        cursor: &mut SendCursor,
        observe: impl Fn(crate::socket_error::PhysicalSocketError),
    ) -> Option<SendOutcome> {
        let report = |e: &io::Error| {
            if let Some(fact) =
                crate::socket_error::PhysicalSocketError::from_syscall(peer.dst.ip(), e)
            {
                observe(fact);
            }
        };
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let mut gso = self.gso.load(Ordering::Relaxed);
            let sock = &self.socket;
            let dst = &peer.sockaddr;
            let outcome = self.send_all_with(
                buf,
                lens,
                &mut gso,
                cursor,
                |pkt| self.backend.send_one(sock, dst, pkt).inspect_err(report),
                |slab, stride, gso| {
                    self.backend
                        .send_segmented(sock, dst, slab, stride, gso)
                        .inspect_err(report)
                },
                |batch| {
                    self.backend
                        .send(sock, dst, batch, &mut false)
                        .inspect_err(report)
                },
            );
            if !gso {
                self.gso.store(false, Ordering::Relaxed);
            }
            outcome
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let send = |pkt: &[u8]| {
                self.socket
                    .try_send_to(pkt, peer.dst)
                    .map(|_| ())
                    .inspect_err(report)
            };
            self.send_all_with(
                buf,
                lens,
                &mut false,
                cursor,
                send,
                |_, _, _| unreachable!(),
                |batch| send(batch[0]).map(|_| 1),
            )
        }
    }

    fn log_drop(&self, error: &io::Error) {
        if let Some(suppressed) = self.drop_log.admit(Instant::now()) {
            tracing::debug!(%error, suppressed, "WireGuard outer send dropped");
        }
    }

    /// `None` leaves the exact uncommitted suffix for EPOLLOUT or the deadline.
    #[allow(clippy::too_many_arguments)]
    fn send_all_with(
        &self,
        buf: &[u8],
        lens: &[u32],
        gso: &mut bool,
        cursor: &mut SendCursor,
        mut submit_one: impl FnMut(&[u8]) -> io::Result<()>,
        mut submit_segmented: impl FnMut(&[u8], u16, &mut bool) -> io::Result<usize>,
        mut submit_batch: impl FnMut(&[&[u8]]) -> io::Result<usize>,
    ) -> Option<SendOutcome> {
        if cursor.deadline.is_some_and(|at| Instant::now() >= at) {
            let error = io::ErrorKind::TimedOut.into();
            self.log_drop(&error);
            return Some(cursor.abandon(lens.len(), &error));
        }
        while cursor.next < lens.len() {
            let end = if cursor.end > cursor.next {
                cursor.end
            } else {
                lens.len()
            };
            let remaining = &lens[cursor.next..end];
            let data = &buf[cursor.offset..];
            let seg = remaining[0] as usize;
            let (result, count) = if lens.len() == 1 {
                (submit_one(&data[..seg]).map(|_| 1), 1)
            } else if *gso {
                let (mut count, mut bytes) = (1, seg);
                for &len in &remaining[1..remaining.len().min(MAX_GSO_SEGMENTS)] {
                    let len = len as usize;
                    if len > seg || bytes + len > MAX_GSO_BYTES {
                        break;
                    }
                    count += 1;
                    bytes += len;
                    if len < seg {
                        break;
                    }
                }
                (submit_segmented(&data[..bytes], seg as u16, gso), count)
            } else {
                let mut slices = [&[][..]; MAX_SEND];
                let count = remaining.len().min(MAX_SEND);
                let mut off = 0;
                for (slot, &len) in slices.iter_mut().zip(remaining) {
                    let end = off + len as usize;
                    *slot = &data[off..end];
                    off = end;
                }
                (submit_batch(&slices[..count]), count)
            };
            cursor.end = cursor.next + count;
            let progress = match result {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    cursor
                        .deadline
                        .get_or_insert_with(|| Instant::now() + WRITABLE_TIMEOUT);
                    return None;
                }
                Ok(n) if n > 0 => n.min(count),
                other => {
                    let error = other
                        .err()
                        .unwrap_or_else(|| io::Error::other("empty UDP send result"));
                    self.log_drop(&error);
                    // After GSO downgrade the fallback syscall only rejected its head.
                    if *gso { count } else { 1 }
                }
            };
            cursor.offset += remaining[..progress]
                .iter()
                .map(|&n| n as usize)
                .sum::<usize>();
            cursor.next += progress;
            cursor.deadline = None;
        }
        Some(SendOutcome::Completed)
    }

    #[cfg(test)]
    pub(super) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
const MAX_SEND: usize = if cfg!(test) { 32 } else { 1 };

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub(super) struct ReceiveBatch(pub Vec<u8>, pub SocketAddr, pub usize);

#[cfg(not(any(target_os = "linux", target_os = "android")))]
impl ReceiveBatch {
    pub(super) fn new(_: usize, bytes: usize) -> Self {
        Self(vec![0; bytes], SocketAddr::from(([0; 4], 0)), 0)
    }
    pub(super) fn receive(&mut self, sock: &UdpSocket) -> io::Result<usize> {
        (self.2, self.1) = sock.try_recv_from(&mut self.0)?;
        Ok(1)
    }
    pub(super) fn single_segment_mut(&mut self, _: usize) -> Option<(SocketAddr, &mut [u8])> {
        Some((self.1, &mut self.0[..self.2]))
    }
    fn buffer_segments_mut(&mut self, _: usize) -> (SocketAddr, std::iter::Empty<&mut [u8]>) {
        (self.1, std::iter::empty())
    }
}

// Assemble one segmented slot and plain packets received separately. No
// dependency on the kernel coalescing any particular number of datagrams.
#[cfg(test)]
struct StagedRx {
    fillers: Vec<u8>,
    plain: Vec<(SocketAddr, Vec<u8>)>,
}

#[cfg(test)]
impl RxBatch<'_> {
    pub(super) fn stage(&mut self, fillers: usize, plain: Vec<(SocketAddr, Vec<u8>)>) {
        self.staged = Some(StagedRx {
            fillers: vec![0; 96 * fillers],
            plain,
        });
    }
}

#[cfg(test)]
impl OuterUdp {
    pub(super) fn send_batches(
        &self,
        buf: &[u8],
        lens: &[u32],
        cursor: &mut SendCursor,
        submit: impl FnMut(&[&[u8]]) -> io::Result<usize>,
    ) -> Option<SendOutcome> {
        self.send_all_with(
            buf,
            lens,
            &mut false,
            cursor,
            |_| Err(io::ErrorKind::WouldBlock.into()),
            |_, _, _| unreachable!(),
            submit,
        )
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn denied_outer_run_reports_only_to_the_observer_and_later_runs_still_send() {
        let target = SocketAddr::from(([255; 4], 1900));
        let outer = OuterUdp::bind(&[target], 0).await.unwrap();
        let fact = std::cell::Cell::new(None);
        outer
            .send_all_target(
                &PeerTarget::new(target, false),
                b"abc",
                &[3],
                &mut SendCursor::default(),
                |f| fact.set(Some(f)),
            )
            .unwrap();
        assert_eq!(
            fact.get(),
            Some(crate::socket_error::PhysicalSocketError {
                dialed_ip: target.ip(),
                os_error: crate::socket_error::SocketOsError::PermissionDenied
            })
        );
        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        outer
            .send_all_target(
                &PeerTarget::new(receiver.local_addr().unwrap(), false),
                b"next",
                &[4],
                &mut SendCursor::default(),
                |_| panic!("successful run reported a failure"),
            )
            .unwrap();
        let mut received = [0; 4];
        assert_eq!(receiver.recv(&mut received).await.unwrap(), 4);
        assert_eq!(&received, b"next");
    }

    #[test]
    fn a_persistent_send_error_logs_once_per_interval_with_the_hidden_count() {
        let log = DropLog::default();
        let start = Instant::now();
        assert_eq!(log.admit(start), Some(0), "the first drop is logged");
        for step in 1..=1000 {
            assert_eq!(log.admit(start + Duration::from_millis(step)), None);
        }
        let later = start + DROP_LOG_INTERVAL;
        assert_eq!(
            log.admit(later),
            Some(1000),
            "the next line reports what it hid"
        );
        assert_eq!(log.admit(later + Duration::from_secs(1)), None);
    }

    #[tokio::test(start_paused = true)]
    async fn partial_run_resumes_only_its_unsent_suffix() {
        for stop in [
            None,
            Some(io::ErrorKind::BrokenPipe),
            Some(io::ErrorKind::TimedOut),
        ] {
            let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            peer.set_nonblocking(true).unwrap();
            let dest = peer.local_addr().unwrap();
            let outer = OuterUdp::bind(&[dest], 0).await.unwrap();
            let dest = SockAddr::from(dest);
            let slab: Vec<u8> = (0..135).collect();
            let mut lens = vec![2; 63];
            lens.extend([1, 4, 4]);
            let mut calls = 0;
            let mut cursor = SendCursor::default();
            let mut gso = true;
            let mut resume = |cursor: &mut SendCursor| {
                outer.send_all_with(
                    &slab,
                    &lens,
                    &mut gso,
                    cursor,
                    |_| unreachable!(),
                    |part, stride, _| {
                        calls += 1;
                        if calls == 2 {
                            return Err(io::ErrorKind::WouldBlock.into());
                        }
                        if calls == 3 && stop == Some(io::ErrorKind::BrokenPipe) {
                            return Err(io::ErrorKind::BrokenPipe.into());
                        }
                        outer
                            .backend
                            .send_segmented(&outer.socket, &dest, part, stride, &mut false)
                    },
                    |_| unreachable!(),
                )
            };
            assert_eq!(resume(&mut cursor), None);
            assert_eq!((cursor.next, cursor.offset), (32, 64));
            let timeout = stop == Some(io::ErrorKind::TimedOut);
            if timeout {
                cursor.deadline = Some(Instant::now());
            }
            let outcome = resume(&mut cursor).unwrap();
            if timeout {
                assert_eq!(outcome, aborted(32, 66, io::ErrorKind::TimedOut.into()));
            } else {
                assert_eq!(outcome, SendOutcome::Completed);
            }
            let accepted = if stop.is_some() { 64 } else { 127 };
            let mut buf = [0; 8];
            for expected in slab[..accepted]
                .chunks(2)
                .chain(slab[127..].chunks(4).filter(|_| !timeout))
            {
                let n = peer.recv(&mut buf).unwrap();
                assert_eq!(&buf[..n], expected, "run suffix after {stop:?}");
            }
            assert_eq!(
                peer.recv(&mut buf).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
    }

    #[tokio::test]
    async fn dual_stack_outer_sends_short_tail_and_receives_ipv4_echo() {
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dest = peer.local_addr().unwrap();
        let outer = OuterUdp::bind(&["[::1]:1".parse().unwrap(), dest], 0)
            .await
            .unwrap();
        assert!(outer.is_v6());
        assert!(!socket2::SockRef::from(&outer.socket).only_v6().unwrap());
        let source = SocketAddr::from(([127, 0, 0, 1], outer.local_addr().unwrap().port()));
        outer
            .send_all_target(
                &PeerTarget::new(dest, true),
                b"abcdef!",
                &[3, 3, 1],
                &mut SendCursor::default(),
                |_| {},
            )
            .unwrap();
        let mut buf = [0; 8];
        for expected in [&b"abc"[..], b"def", b"!"] {
            let (n, from) = tokio::time::timeout(Duration::from_secs(1), peer.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(from, source);
            assert_eq!(&buf[..n], expected);
        }
        assert_eq!(peer.send_to(&buf[..1], source).await.unwrap(), 1);
        let mut batch = ReceiveBatch::new(RX_MSGS, 65535);
        let count = batch.receive(&outer.socket).unwrap();
        assert_eq!(count, 1);
        let first = &batch.buffers()[0];
        assert_eq!(first.segments().collect::<Vec<_>>(), vec![&b"!"[..]]);
        assert_eq!(first.peer().ip().to_canonical(), dest.ip());
        assert_eq!(first.peer().port(), dest.port());
    }

    #[tokio::test]
    async fn a_burst_far_beyond_the_marked_sockets_queue_is_kept() {
        const BURST: usize = 20_000;
        let probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        if !force_rcvbuf(&probe, 1 << 20) {
            eprintln!("skipped: SO_RCVBUFFORCE needs CAP_NET_ADMIN");
            return;
        }
        let outer = OuterUdp::bind(&[SocketAddr::from(([127, 0, 0, 1], 1))], 1 << 30)
            .await
            .unwrap();
        // The request is capped however large the memory limit is.
        let effective = socket2::SockRef::from(&outer.socket)
            .recv_buffer_size()
            .unwrap();
        assert_eq!(effective, 2 * RCVBUF_CAP);
        let port = outer.local_addr().unwrap().port();
        // Nothing drains while the burst lands, like an owner busy with other work: ~20 MB of
        // datagram accounting, more than the 8 MiB request every marked socket starts with and
        // well inside the cap.
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let payload = [0x5a_u8; 1200];
        for _ in 0..BURST {
            sender.send_to(&payload, ("127.0.0.1", port)).unwrap();
        }
        let mut batch = ReceiveBatch::new(RX_MSGS, 65535);
        let mut received = 0;
        loop {
            match batch.receive(&outer.socket) {
                Ok(n) => {
                    received += batch.buffers()[..n]
                        .iter()
                        .map(|b| b.segments().count())
                        .sum::<usize>();
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("receive failed: {error}"),
            }
        }
        assert_eq!(
            received, BURST,
            "the kernel dropped datagrams at the outer socket"
        );
    }

    #[tokio::test]
    async fn gso_disabled_batches_mixed_sizes_and_reuses_short_receive() {
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dest = peer.local_addr().unwrap();
        let outer = OuterUdp::bind(&[dest], 0).await.unwrap();
        outer.gso.store(false, Ordering::Relaxed);
        let target = PeerTarget::new(dest, outer.is_v6());
        outer
            .send_all_target(
                &target,
                b"aBBcccDDDD",
                &[1, 2, 3, 4],
                &mut SendCursor::default(),
                |_| panic!("unexpected send error"),
            )
            .unwrap();
        let mut buf = [0u8; 16];
        for expected in [&b"a"[..], b"BB", b"ccc", b"DDDD"] {
            let (n, _) = tokio::time::timeout(Duration::from_secs(1), peer.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], expected);
        }

        let outer_addr = SocketAddr::from(([127, 0, 0, 1], outer.local_addr().unwrap().port()));
        let mut batch = ReceiveBatch::new(RX_MSGS, 65535);
        for msg in [&b"first"[..], b"second"] {
            peer.send_to(msg, outer_addr).await.unwrap();
            let n = batch.receive(&outer.socket).unwrap();
            assert_eq!(n, 1);
            let (_, data) = batch.single_segment_mut(0).unwrap();
            assert_eq!(data, msg);
        }
    }

    #[tokio::test]
    async fn gso_disabled_single_packet_error_preserves_prefix_and_delivers_subsequent_packets() {
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dest = peer.local_addr().unwrap();
        let outer = OuterUdp::bind(&[dest], 0).await.unwrap();
        outer.gso.store(false, Ordering::Relaxed);
        let target = PeerTarget::new(dest, outer.is_v6());

        // Trigger real EMSGSIZE (> 65507 bytes), first at the head and then
        // after a committed prefix. The independent suffix must arrive once.
        let oversize = vec![0xee; 65_508];
        let prefix = [0x11; 64];
        let mid = [0x22; 96];
        let tail = [0x33; 128];
        let packets = [&prefix[..], &oversize, &mid, &tail];
        let expected = [&prefix[..], &mid[..], &tail[..]];
        let lens = packets.map(|p| p.len() as u32);
        let mut buf = [0; 256];
        for start in [1, 0] {
            let bytes = packets[start..].concat();
            outer
                .send_all_target(
                    &target,
                    &bytes,
                    &lens[start..],
                    &mut SendCursor::default(),
                    |_| {},
                )
                .unwrap();
            for packet in &expected[start..] {
                let (n, _) = tokio::time::timeout(Duration::from_secs(1), peer.recv_from(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(&buf[..n], *packet);
            }
            assert_eq!(
                peer.try_recv(&mut buf).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
    }

    // Offload is optional: 63 plain packets need several receives, while GRO
    // can fit this entire run in one slot. Check the actual socket either way.
    #[tokio::test]
    async fn segmented_run_preserves_all_datagrams_across_receive_batches() {
        let receiver = OuterUdp::bind(&["127.0.0.1:1".parse().unwrap()], 0)
            .await
            .unwrap();
        let dst = SocketAddr::from(([127, 0, 0, 1], receiver.local_addr().unwrap().port()));
        let sender = OuterUdp::bind(&[dst], 0).await.unwrap();
        let target = PeerTarget::new(dst, sender.is_v6());
        let mut bytes = [0; 63 * 96];
        for (index, packet) in bytes.chunks_mut(96).enumerate() {
            packet[0] = index as u8;
        }
        sender
            .send_all_target(
                &target,
                &bytes,
                &[96; 63],
                &mut SendCursor::default(),
                |_| panic!("loopback send failed"),
            )
            .unwrap();
        let mut rx = ReceiveBatch::new(RX_MSGS, 65535);
        let mut received = 0;
        tokio::time::timeout(Duration::from_secs(2), async {
            while received < 63 {
                let n = match rx.receive(&receiver.socket) {
                    Ok(n) => n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        tokio::task::yield_now().await;
                        continue;
                    }
                    Err(e) => panic!("unexpected recv error: {e}"),
                };
                for i in 0..n {
                    for packet in rx.buffer_segments_mut(i).1 {
                        assert_eq!(packet, &bytes[received * 96..(received + 1) * 96]);
                        received += 1;
                    }
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(received, 63);
    }

    async fn batch_peer() -> (std::net::UdpSocket, OuterUdp) {
        let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.set_nonblocking(true).unwrap();
        let outer = OuterUdp::bind(&[peer.local_addr().unwrap()], 0)
            .await
            .unwrap();
        (peer, outer)
    }

    fn aborted(from: usize, to: usize, error: io::Error) -> SendOutcome {
        SendOutcome::Partial {
            aborted: vec![(from, to, FlushError::from_io(&error))],
        }
    }

    #[tokio::test]
    async fn send_batches_isolates_errors_and_zero_progress_and_aborts_on_writable_timeout() {
        let (peer, outer) = batch_peer().await;
        let dest = peer.local_addr().unwrap();
        let dest_sockaddr = SockAddr::from(dest);
        let sock = &outer.socket;

        // Case 1: first packet returns EACCES (observed), remaining mixed-length packets succeed.
        let mut observed = 0usize;
        let mut first = true;
        outer
            .send_batches(
                b"BAD_96_BYTES_128_TAIL",
                &[4, 9, 8],
                &mut SendCursor::default(),
                |batch| {
                    let res = if first {
                        first = false;
                        Err(io::Error::from_raw_os_error(libc::EACCES))
                    } else {
                        let mut no_gso = false;
                        outer.backend.send(sock, &dest_sockaddr, batch, &mut no_gso)
                    };
                    if let Err(ref e) = res
                        && crate::socket_error::PhysicalSocketError::from_syscall(dest.ip(), e)
                            .is_some()
                    {
                        observed += 1;
                    }
                    res
                },
            )
            .unwrap();
        assert_eq!(observed, 1);
        let mut rbuf = [0u8; 32];
        for expected in [&b"96_BYTES_"[..], &b"128_TAIL"[..]] {
            let n = peer.recv(&mut rbuf).unwrap();
            assert_eq!(&rbuf[..n], expected);
        }
        assert_eq!(
            peer.recv(&mut rbuf).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );

        // Case 2: committed prefix, then EMSGSIZE, then Ok(0), then trailing independent packet.
        let mut step = 0usize;
        outer
            .send_batches(
                b"PRE!ERR!ZRO!TAIL!!",
                &[4, 4, 4, 6],
                &mut SendCursor::default(),
                |batch| {
                    step += 1;
                    let mut no_gso = false;
                    match step {
                        1 => outer
                            .backend
                            .send(sock, &dest_sockaddr, &batch[..1], &mut no_gso),
                        2 => Err(io::Error::from_raw_os_error(libc::EMSGSIZE)),
                        3 => Ok(0),
                        _ => outer.backend.send(sock, &dest_sockaddr, batch, &mut no_gso),
                    }
                },
            )
            .unwrap();
        for expected in [&b"PRE!"[..], &b"TAIL!!"[..]] {
            let n = peer.recv(&mut rbuf).unwrap();
            assert_eq!(&rbuf[..n], expected);
        }
        assert_eq!(
            peer.recv(&mut rbuf).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );

        let mut cursor = SendCursor::default();
        let blocked = |_: &[&[u8]]| Err(io::ErrorKind::WouldBlock.into());
        let attempt =
            |cursor: &mut SendCursor| outer.send_batches(b"AABBCCDD", &[2; 4], cursor, blocked);
        assert!(attempt(&mut cursor).is_none());
        let deadline = cursor.deadline.unwrap();
        assert!(attempt(&mut cursor).is_none());
        assert_eq!(
            cursor.deadline,
            Some(deadline),
            "spurious readiness must not extend the wait"
        );
        cursor.deadline = Some(Instant::now());
        assert_eq!(
            attempt(&mut cursor),
            Some(aborted(0, 4, io::ErrorKind::TimedOut.into()))
        );
    }

    #[tokio::test]
    async fn send_batches_reports_abandoned_suffix_without_offering_next_batch() {
        use std::cell::Cell;
        let (peer, outer) = batch_peer().await;
        let dest_sockaddr = SockAddr::from(peer.local_addr().unwrap());
        let sock = &outer.socket;
        let mut lens = vec![96; MAX_SEND];
        lens.push(128);
        let buf = vec![1; 96 * MAX_SEND + 128];
        for prefix in [0, 10] {
            let mut cursor = SendCursor::default();
            let mut calls = 0;
            let result = outer.send_batches(&buf, &lens, &mut cursor, |batch| {
                calls += 1;
                let consumed = if calls == 1 { 0 } else { prefix };
                assert_eq!(batch.len(), MAX_SEND - consumed);
                assert!(batch.iter().all(|packet| packet.len() == 96));
                if calls == 1 && prefix > 0 {
                    return Ok(prefix);
                }
                Err(io::ErrorKind::WouldBlock.into())
            });
            assert!(result.is_none());
            assert_eq!((cursor.next, cursor.offset), (prefix, prefix * 96));
            cursor.deadline = Some(Instant::now());
            assert_eq!(
                outer.send_batches(&buf, &lens, &mut cursor, |_| panic!("late send")),
                Some(aborted(prefix, 33, io::ErrorKind::TimedOut.into()))
            );
        }

        // Ordinary per-packet EMSGSIZE on #1 followed by successful suffix (including #33).
        let first = Cell::new(true);
        let outcome = outer
            .send_batches(&buf, &lens, &mut SendCursor::default(), |batch| {
                if first.replace(false) {
                    Err(io::Error::from_raw_os_error(libc::EMSGSIZE))
                } else {
                    let mut no_gso = false;
                    outer.backend.send(sock, &dest_sockaddr, batch, &mut no_gso)
                }
            })
            .unwrap();
        assert_eq!(outcome, SendOutcome::Completed);
        let mut recv = [0u8; 256];
        let mut received_lens = Vec::new();
        while let Ok(n) = peer.recv(&mut recv) {
            received_lens.push(n);
        }
        assert_eq!(received_lens.len(), 32);
        assert_eq!(received_lens.last(), Some(&128));

        let mut cursor = SendCursor::default();
        let mut one = |error| {
            outer.send_all_with(
                &buf,
                &[128],
                &mut false,
                &mut cursor,
                |_| Err(io::Error::from(error)),
                |_, _, _| unreachable!(),
                |_| unreachable!(),
            )
        };
        assert!(one(io::ErrorKind::WouldBlock).is_none());
        assert_eq!(
            one(io::ErrorKind::InvalidInput),
            Some(SendOutcome::Completed)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn mid_buffer_gso_downgrade_hands_remaining_entries_to_send_batches() {
        let (_peer, outer) = batch_peer().await;

        // Both a two-packet GSO prefix and an immediate downgrade leave 33
        // tagged packets: one more than the fallback syscall can submit.
        for prefix in [0, 2] {
            let mut lens = vec![80; prefix];
            lens.extend([96; 33]);
            let buf: Vec<_> = lens
                .iter()
                .enumerate()
                .flat_map(|(i, &n)| std::iter::repeat_n(i as u8, n as usize))
                .collect();
            for blocked in [false, true] {
                let mut gso = true;
                let mut cursor = SendCursor::default();
                let mut offered = Vec::new();
                let mut first = true;
                let fallback = || {
                    if blocked {
                        Err(io::ErrorKind::WouldBlock.into())
                    } else {
                        Err(io::Error::from_raw_os_error(libc::ECONNREFUSED))
                    }
                };
                let result = outer.send_all_with(
                    &buf,
                    &lens,
                    &mut gso,
                    &mut cursor,
                    |_| unreachable!(),
                    |slab, stride, enabled| {
                        assert!(*enabled);
                        *enabled = false;
                        if prefix == 0 {
                            return fallback();
                        }
                        assert_eq!((slab.len(), stride, slab[0], slab[80]), (160, 80, 0, 1));
                        Ok(prefix)
                    },
                    |batch| {
                        assert!(!blocked || prefix == 2);
                        if prefix == 2 && std::mem::take(&mut first) {
                            assert_eq!(batch.len(), MAX_SEND);
                            assert_eq!(batch.last().unwrap()[0], 33);
                            return fallback();
                        }
                        offered.extend(batch.iter().map(|p| p[0]));
                        Ok(batch.len())
                    },
                );
                assert!(!gso);
                if blocked {
                    assert!(result.is_none() && offered.is_empty());
                    let err = io::Error::from_raw_os_error(libc::EMFILE);
                    assert_eq!(
                        cursor.abandon(lens.len(), &err),
                        aborted(prefix, lens.len(), err)
                    );
                } else {
                    assert_eq!(result, Some(SendOutcome::Completed));
                    assert_eq!(
                        offered,
                        (prefix as u8 + 1..lens.len() as u8).collect::<Vec<_>>()
                    );
                }
            }
        }
        // Fallback accepted exactly MAX_SEND; only packet 33 remains.
        let mut gso = true;
        let result = outer.send_all_with(
            &(0..33).collect::<Vec<_>>(),
            &[1; 33],
            &mut gso,
            &mut SendCursor::default(),
            |_| unreachable!(),
            |_, _, enabled| {
                assert!(*enabled);
                *enabled = false;
                Ok(MAX_SEND)
            },
            |batch| {
                assert_eq!(batch, &[&[32u8][..]]);
                Ok(1)
            },
        );
        assert!(!gso);
        assert_eq!(result, Some(SendOutcome::Completed));
    }
}
