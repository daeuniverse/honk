//! Marked outer UDP socket with batched receive and segmented ciphertext runs.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use honk_io::udp::{BackendKind, MAX_SEND, ReceiveBatch};
use parking_lot::Mutex;
use socket2::SockAddr;
use tokio::io::Interest;
use tokio::io::unix::{AsyncFd, AsyncFdReadyGuard};

/// Messages per `recvmmsg`; with GRO each may carry up to 64 datagrams.
pub(super) const RX_MSGS: usize = 16;
/// Kernel UDP GSO limits a send to 64 segments and 65535 payload bytes.
const MAX_GSO_SEGMENTS: usize = honk_netstack::MAX_USO_TX;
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
    /// Every packet in `lens` was offered to the socket without a `wait_writable` failure
    /// or timeout (including any individually attempted packet rejected by the kernel).
    Completed,
    /// One or more `[start, end)` packet ranges were abandoned because `wait_writable`
    /// failed or timed out; callers waiting on those sequences must see the error.
    Partial {
        aborted: Vec<(usize, usize, FlushError)>,
    },
}

enum RunOutcome {
    Done(SendOutcome),
    Downgraded {
        next_index: usize,
        next_off: usize,
        aborted: Vec<(usize, usize, FlushError)>,
    },
}

pub(super) struct OuterUdp {
    /// Registered with `Interest::READABLE` only so UDP TX completions (`sock_wfree`) never
    /// trigger spurious `EPOLLOUT` wakeups on the owner's epoll wait.
    socket: AsyncFd<std::net::UdpSocket>,
    backend: BackendKind,
    gro: bool,
    gso: AtomicBool,
    v6: bool,
    drop_log: DropLog,
}

/// Cached wire destination for the tunnel's outer peer, avoiding per-batch `SockAddr` conversion.
pub(super) struct PeerTarget {
    raw: SocketAddr,
    dst: SocketAddr,
    sockaddr: SockAddr,
}

impl PeerTarget {
    pub(super) fn new(raw: SocketAddr, v6: bool) -> Self {
        let dst = map_dst(raw, v6);
        let sockaddr = SockAddr::from(dst);
        Self { raw, dst, sockaddr }
    }

    #[inline]
    pub(super) fn update(&mut self, raw: SocketAddr, v6: bool) {
        if self.raw != raw {
            self.raw = raw;
            self.dst = map_dst(raw, v6);
            self.sockaddr = SockAddr::from(self.dst);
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

/// Receive scratch reused for the tunnel's lifetime (buffers + syscall headers).
pub(super) struct RxBatch {
    inner: ReceiveBatch,
    #[cfg(test)]
    staged: Option<StagedRx>,
}

impl RxBatch {
    pub(super) fn new(socket: &OuterUdp, mtu: u16) -> Self {
        let len = if socket.gro {
            usize::from(u16::MAX)
        } else {
            (usize::from(mtu) + 64).clamp(2048, usize::from(u16::MAX))
        };
        Self {
            inner: ReceiveBatch::new(RX_MSGS, len),
            #[cfg(test)]
            staged: None,
        }
    }

    #[inline]
    pub(super) fn len(&self) -> usize {
        self.inner.len()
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

    #[cfg(test)]
    pub(super) fn bufs(&self) -> &[honk_io::udp::Buffer] {
        self.inner.buffers()
    }
}

/// Largest receive queue requested, in accounted bytes (the kernel reports and enforces twice
/// that). `SO_RCVBUFFORCE` ignores `rmem_max`, so unauthenticated junk could otherwise pin that
/// much kernel memory per tunnel, and a queue that never drops is a queue that delays: at 5 Gbit/s
/// 128 MiB is ~150 ms of standing latency for every flow. 200 concurrent 16 MiB downloads lost
/// 0–0.6 % of their datagrams at this size (1.4–2.4 % at the 8 MiB the marked socket starts
/// with), against 0 % and 200+ ms at 128 MiB and above.
const RCVBUF_CAP: usize = 64 << 20;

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
    let forced = force_rcvbuf(socket, request);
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
        let backend = BackendKind::Epoll;
        let gro = backend.enable_gro(&std_socket).is_ok();
        // SAFETY: `std::net::UdpSocket` uniquely owns its open descriptor until `AsyncFd` drops it.
        let socket = unsafe { AsyncFd::register_with_interest(std_socket, Interest::READABLE) }
            .map_err(io::Error::from)?;
        Ok(Self {
            socket,
            backend,
            gro,
            gso: AtomicBool::new(true),
            v6,
            drop_log: DropLog::default(),
        })
    }

    pub(super) fn is_v6(&self) -> bool {
        self.v6
    }

    pub(super) async fn readable(&self) -> io::Result<AsyncFdReadyGuard<'_, std::net::UdpSocket>> {
        self.socket.readable().await
    }

    /// Receives using an already-acquired readiness guard. When `recvmmsg(..., MSG_DONTWAIT, NULL)`
    /// returns strictly fewer than `batch.len()` messages, the kernel already observed `EAGAIN` on
    /// the next datagram, so we clear readiness immediately without a second `EAGAIN` syscall.
    pub(super) fn recv_with_guard(
        &self,
        guard: &mut AsyncFdReadyGuard<'_, std::net::UdpSocket>,
        batch: &mut RxBatch,
    ) -> io::Result<usize> {
        match batch.inner.receive(guard.get_inner()) {
            Ok(n) => {
                if n < batch.len() {
                    guard.clear_ready();
                }
                Ok(n)
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                guard.clear_ready();
                Err(error)
            }
            Err(error) => Err(error),
        }
    }

    /// Returns the number of filled messages in `batch` if Tokio's cached readiness is set.
    pub(super) fn try_recv(&self, batch: &mut RxBatch) -> io::Result<usize> {
        self.socket
            .try_io(Interest::READABLE, |sock| batch.inner.receive(sock))
    }

    /// Rare fallback when a nonblocking UDP send hits `WouldBlock`: waits for `EPOLLOUT` on a
    /// temporary dup'd descriptor so the hot path never subscribes to `EPOLLOUT`.
    async fn wait_writable(&self) -> io::Result<()> {
        let cloned = self.socket.get_ref().try_clone()?;
        // SAFETY: `cloned` is a freshly dup'd `std::net::UdpSocket` owned by `write_fd` until drop.
        let write_fd = unsafe { AsyncFd::register_with_interest(cloned, Interest::WRITABLE) }
            .map_err(io::Error::from)?;
        let _ = write_fd.writable().await?;
        Ok(())
    }

    /// Sends back-to-back ciphertexts (`lens` are their sizes), using direct `sendto` for single
    /// packets, UDP GSO for runs of equal size, and coalesced `sendmmsg` for consecutive non-GSO
    /// packets. Failures drop only the GSO run or single non-GSO datagram they hit unless waiting
    /// for writability times out or fails, in which case unattempted/abandoned ranges are reported.
    pub(super) async fn send_all_target(
        &self,
        peer: &PeerTarget,
        buf: &[u8],
        lens: &[u32],
        observe: impl Fn(crate::socket_error::PhysicalSocketError),
    ) -> SendOutcome {
        let sock = self.socket.get_ref();
        let report = |e: &io::Error| {
            if let Some(fact) =
                crate::socket_error::PhysicalSocketError::from_syscall(peer.dst.ip(), e)
            {
                observe(fact);
            }
        };
        let mut gso = self.gso.load(Ordering::Relaxed);
        self.send_all_with(
            buf,
            lens,
            &mut gso,
            |pkt| {
                self.backend
                    .send_one(sock, &peer.sockaddr, pkt)
                    .inspect_err(report)
            },
            |slab, stride, gso| {
                let enabled = *gso;
                let sent = self
                    .backend
                    .send_segmented(sock, &peer.sockaddr, slab, stride, gso);
                if enabled && !*gso {
                    self.gso.store(false, Ordering::Relaxed);
                }
                sent.inspect_err(report)
            },
            |batch| {
                let mut no_gso = false;
                self.backend
                    .send(sock, &peer.sockaddr, batch, &mut no_gso)
                    .inspect_err(report)
            },
            || self.wait_writable(),
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_all_with<F: Future<Output = io::Result<()>>>(
        &self,
        buf: &[u8],
        lens: &[u32],
        gso: &mut bool,
        mut submit_one: impl FnMut(&[u8]) -> io::Result<()>,
        mut submit_segmented: impl FnMut(&[u8], u16, &mut bool) -> io::Result<usize>,
        mut submit_batch: impl FnMut(&[&[u8]]) -> io::Result<usize>,
        writable: impl Fn() -> F,
    ) -> SendOutcome {
        if lens.is_empty() {
            return SendOutcome::Completed;
        }
        if lens.len() == 1 {
            let slab = &buf[..lens[0] as usize];
            return self.send_one(slab, |pkt| submit_one(pkt), writable).await;
        }
        if *gso {
            match self
                .send_runs(buf, lens, gso, &mut submit_segmented, &writable)
                .await
            {
                RunOutcome::Done(outcome) => return outcome,
                RunOutcome::Downgraded {
                    next_index,
                    next_off,
                    mut aborted,
                } => {
                    let tail = self
                        .send_batches(
                            &buf[next_off..],
                            &lens[next_index..],
                            &mut submit_batch,
                            &writable,
                        )
                        .await;
                    if let SendOutcome::Partial {
                        aborted: tail_aborted,
                    } = tail
                    {
                        aborted.extend(
                            tail_aborted.into_iter().map(|(start, end, err)| {
                                (start + next_index, end + next_index, err)
                            }),
                        );
                    }
                    return if aborted.is_empty() {
                        SendOutcome::Completed
                    } else {
                        SendOutcome::Partial { aborted }
                    };
                }
            }
        }
        // GSO disabled: batch all packets directly via `sendmmsg` regardless of differing sizes.
        self.send_batches(buf, lens, submit_batch, writable).await
    }

    async fn send_one<F: Future<Output = io::Result<()>>>(
        &self,
        slab: &[u8],
        mut submit: impl FnMut(&[u8]) -> io::Result<()>,
        writable: impl Fn() -> F,
    ) -> SendOutcome {
        loop {
            let (error, aborted) = match submit(slab) {
                Ok(_) => return SendOutcome::Completed,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    match tokio::time::timeout(WRITABLE_TIMEOUT, writable()).await {
                        Ok(Ok(())) => continue,
                        Ok(Err(e)) => (e, true),
                        Err(_) => (io::ErrorKind::TimedOut.into(), true),
                    }
                }
                Err(e) => (e, false),
            };
            if let Some(suppressed) = self.drop_log.admit(Instant::now()) {
                tracing::debug!(%error, suppressed, "WireGuard outer send dropped");
            }
            return if aborted {
                SendOutcome::Partial {
                    aborted: vec![(0, 1, FlushError::from_io(&error))],
                }
            } else {
                SendOutcome::Completed
            };
        }
    }

    pub(super) async fn send_batches<F: Future<Output = io::Result<()>>>(
        &self,
        buf: &[u8],
        lens: &[u32],
        mut submit: impl FnMut(&[&[u8]]) -> io::Result<usize>,
        writable: impl Fn() -> F,
    ) -> SendOutcome {
        let mut off = 0usize;
        let mut i = 0usize;
        let mut slices: [&[u8]; MAX_SEND] = [&[]; MAX_SEND];
        while i < lens.len() {
            let count = (lens.len() - i).min(MAX_SEND);
            let mut cur = off;
            for (slot, &len) in slices[..count].iter_mut().zip(&lens[i..i + count]) {
                let end = cur + len as usize;
                *slot = &buf[cur..end];
                cur = end;
            }
            let mut done = 0usize;
            while done < count {
                let (error, abort_batch) = match submit(&slices[done..count]) {
                    Ok(0) => (io::Error::other("empty nonblocking sendmmsg result"), false),
                    Ok(k) => {
                        done = (done + k).min(count);
                        continue;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        match tokio::time::timeout(WRITABLE_TIMEOUT, writable()).await {
                            Ok(Ok(())) => continue,
                            Ok(Err(e)) => (e, true),
                            Err(_) => (io::ErrorKind::TimedOut.into(), true),
                        }
                    }
                    Err(e) => (e, false),
                };
                if let Some(suppressed) = self.drop_log.admit(Instant::now()) {
                    tracing::debug!(%error, suppressed, "WireGuard outer send dropped");
                }
                if abort_batch {
                    return SendOutcome::Partial {
                        aborted: vec![(i + done, lens.len(), FlushError::from_io(&error))],
                    };
                }
                done += 1;
            }
            off = cur;
            i += count;
        }
        SendOutcome::Completed
    }

    #[cfg(test)]
    pub(super) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.get_ref().local_addr()
    }

    #[cfg(test)]
    pub(super) async fn send_all(
        &self,
        dst: SocketAddr,
        buf: &[u8],
        lens: &[u32],
        observe: impl Fn(crate::socket_error::PhysicalSocketError),
    ) -> SendOutcome {
        let peer = PeerTarget::new(dst, self.v6);
        self.send_all_target(&peer, buf, lens, observe).await
    }

    async fn send_runs<F: Future<Output = io::Result<()>>>(
        &self,
        buf: &[u8],
        lens: &[u32],
        gso: &mut bool,
        mut submit: impl FnMut(&[u8], u16, &mut bool) -> io::Result<usize>,
        writable: impl Fn() -> F,
    ) -> RunOutcome {
        let mut aborted: Vec<(usize, usize, FlushError)> = Vec::new();
        let (mut off, mut i) = (0, 0);
        while i < lens.len() {
            let seg = lens[i] as usize;
            let (mut bytes, mut j) = (seg, i + 1);
            while j < lens.len() && j - i < MAX_GSO_SEGMENTS {
                let len = lens[j] as usize;
                if len > seg || bytes + len > MAX_GSO_BYTES {
                    break;
                }
                bytes += len;
                j += 1;
                if len < seg {
                    break;
                }
            }
            let end = off + bytes;
            loop {
                let (error, wait_failed) = match submit(&buf[off..end], seg as u16, gso) {
                    Ok(k) if k >= j - i => break,
                    Ok(0) => (
                        io::Error::other("empty nonblocking segmented send result"),
                        None,
                    ),
                    Ok(k) => {
                        off += lens[i..i + k].iter().map(|&n| n as usize).sum::<usize>();
                        i += k;
                        if !*gso {
                            return RunOutcome::Downgraded {
                                next_index: i,
                                next_off: off,
                                aborted,
                            };
                        }
                        continue;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        match tokio::time::timeout(WRITABLE_TIMEOUT, writable()).await {
                            Ok(Ok(())) => {
                                if !*gso {
                                    return RunOutcome::Downgraded {
                                        next_index: i,
                                        next_off: off,
                                        aborted,
                                    };
                                }
                                continue;
                            }
                            Ok(Err(e)) => (e, Some(true)),
                            Err(_) => (io::ErrorKind::TimedOut.into(), Some(!*gso)),
                        }
                    }
                    Err(e) => (e, None),
                };
                if let Some(suppressed) = self.drop_log.admit(Instant::now()) {
                    tracing::debug!(%error, suppressed, "WireGuard outer send dropped");
                }
                match wait_failed {
                    Some(true) => {
                        aborted.push((i, lens.len(), FlushError::from_io(&error)));
                        return RunOutcome::Done(SendOutcome::Partial { aborted });
                    }
                    Some(false) => {
                        aborted.push((i, j, FlushError::from_io(&error)));
                        break;
                    }
                    None if !*gso => {
                        off += lens[i] as usize;
                        i += 1;
                        if i < lens.len() {
                            return RunOutcome::Downgraded {
                                next_index: i,
                                next_off: off,
                                aborted,
                            };
                        }
                        return RunOutcome::Done(if aborted.is_empty() {
                            SendOutcome::Completed
                        } else {
                            SendOutcome::Partial { aborted }
                        });
                    }
                    None => break,
                }
            }
            off = end;
            i = j;
            if !*gso && i < lens.len() {
                return RunOutcome::Downgraded {
                    next_index: i,
                    next_off: off,
                    aborted,
                };
            }
        }
        RunOutcome::Done(if aborted.is_empty() {
            SendOutcome::Completed
        } else {
            SendOutcome::Partial { aborted }
        })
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
impl RxBatch {
    pub(super) fn stage(&mut self, fillers: usize, plain: Vec<(SocketAddr, Vec<u8>)>) {
        self.staged = Some(StagedRx {
            fillers: vec![0; 96 * fillers],
            plain,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn denied_outer_run_reports_only_to_the_observer_and_later_runs_still_send() {
        let target = SocketAddr::from(([255; 4], 1900));
        let outer = OuterUdp::bind(&[target], 0).await.unwrap();
        let fact = std::cell::Cell::new(None);
        outer
            .send_all(target, b"abc", &[3], |f| fact.set(Some(f)))
            .await;
        assert_eq!(
            fact.get(),
            Some(crate::socket_error::PhysicalSocketError {
                dialed_ip: target.ip(),
                os_error: crate::socket_error::SocketOsError::PermissionDenied
            })
        );
        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        outer
            .send_all(receiver.local_addr().unwrap(), b"next", &[4], |_| {
                panic!("successful run reported a failure")
            })
            .await;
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
        use std::cell::Cell;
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
            let waits = Cell::new(0);
            let mut gso = true;
            let _ = outer
                .send_runs(
                    &slab,
                    &lens,
                    &mut gso,
                    |part, stride, _| {
                        calls += 1;
                        if calls == 2 {
                            return Err(io::ErrorKind::WouldBlock.into());
                        }
                        if calls == 3 && stop == Some(io::ErrorKind::BrokenPipe) {
                            return Err(io::ErrorKind::BrokenPipe.into());
                        }
                        outer.backend.send_segmented(
                            outer.socket.get_ref(),
                            &dest,
                            part,
                            stride,
                            &mut false,
                        )
                    },
                    || async {
                        waits.set(waits.get() + 1);
                        if stop == Some(io::ErrorKind::TimedOut) {
                            std::future::pending::<()>().await;
                        }
                        Ok(())
                    },
                )
                .await;
            assert_eq!(waits.get(), 1);
            let accepted = if stop.is_some() { 64 } else { 127 };
            let mut buf = [0; 8];
            for expected in slab[..accepted].chunks(2).chain(slab[127..].chunks(4)) {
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
        assert!(
            !socket2::SockRef::from(outer.socket.get_ref())
                .only_v6()
                .unwrap()
        );
        let source = SocketAddr::from((
            [127, 0, 0, 1],
            outer.socket.get_ref().local_addr().unwrap().port(),
        ));
        outer.send_all(dest, b"abcdef!", &[3, 3, 1], |_| {}).await;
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
        let mut guard = tokio::time::timeout(Duration::from_secs(1), outer.readable())
            .await
            .unwrap()
            .unwrap();
        let mut batch = RxBatch::new(&outer, 1420);
        let count = outer.recv_with_guard(&mut guard, &mut batch).unwrap();
        assert_eq!(count, 1);
        let first = &batch.bufs()[0];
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
        let effective = socket2::SockRef::from(outer.socket.get_ref())
            .recv_buffer_size()
            .unwrap();
        assert_eq!(effective, 2 * RCVBUF_CAP);
        let port = outer.socket.get_ref().local_addr().unwrap().port();
        // Nothing drains while the burst lands, like an owner busy with other work: ~20 MB of
        // datagram accounting, more than the 8 MiB request every marked socket starts with and
        // well inside the cap.
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let payload = [0x5a_u8; 1200];
        for _ in 0..BURST {
            sender.send_to(&payload, ("127.0.0.1", port)).unwrap();
        }
        let _ = outer.readable().await.unwrap();
        let mut batch = RxBatch::new(&outer, 1420);
        let mut received = 0;
        loop {
            match outer.try_recv(&mut batch) {
                Ok(n) => {
                    received += batch.bufs()[..n]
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
    async fn gso_disabled_batches_mixed_sizes_and_short_recv_rearms_readability() {
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dest = peer.local_addr().unwrap();
        let outer = OuterUdp::bind(&[dest], 0).await.unwrap();
        outer.gso.store(false, Ordering::Relaxed);
        let target = PeerTarget::new(dest, outer.is_v6());
        outer
            .send_all_target(&target, b"aBBcccDDDD", &[1, 2, 3, 4], |_| {
                panic!("unexpected send error")
            })
            .await;
        let mut buf = [0u8; 16];
        for expected in [&b"a"[..], b"BB", b"ccc", b"DDDD"] {
            let (n, _) = tokio::time::timeout(Duration::from_secs(1), peer.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], expected);
        }

        // Verify recv_with_guard clears readiness on short batch and wakes again on next packet.
        let outer_addr = SocketAddr::from((
            [127, 0, 0, 1],
            outer.socket.get_ref().local_addr().unwrap().port(),
        ));
        let mut batch = RxBatch::new(&outer, 1420);
        for msg in [&b"first"[..], b"second"] {
            peer.send_to(msg, outer_addr).await.unwrap();
            let mut guard = tokio::time::timeout(Duration::from_secs(1), outer.readable())
                .await
                .unwrap()
                .unwrap();
            let n = outer.recv_with_guard(&mut guard, &mut batch).unwrap();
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
                .send_all_target(&target, &bytes, &lens[start..], |_| {})
                .await;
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
            .send_all_target(&target, &bytes, &[96; 63], |_| {
                panic!("loopback send failed")
            })
            .await;
        let mut rx = RxBatch::new(&receiver, 1420);
        let mut received = 0;
        tokio::time::timeout(Duration::from_secs(2), async {
            while received < 63 {
                let mut guard = tokio::time::timeout(Duration::from_secs(1), receiver.readable())
                    .await
                    .unwrap()
                    .unwrap();
                let n = match receiver.recv_with_guard(&mut guard, &mut rx) {
                    Ok(n) => n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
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

    async fn emfile() -> io::Result<()> {
        Err(io::Error::from_raw_os_error(libc::EMFILE))
    }

    #[tokio::test(start_paused = true)]
    async fn send_batches_isolates_errors_and_zero_progress_and_aborts_on_writable_timeout() {
        use std::cell::Cell;

        let (peer, outer) = batch_peer().await;
        let dest = peer.local_addr().unwrap();
        let dest_sockaddr = SockAddr::from(dest);
        let sock = outer.socket.get_ref();

        // Case 1: first packet returns EACCES (observed), remaining mixed-length packets succeed.
        let mut observed = 0usize;
        let mut first = true;
        outer
            .send_batches(
                b"BAD_96_BYTES_128_TAIL",
                &[4, 9, 8],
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
                || async { Ok(()) },
            )
            .await;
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
                || async { Ok(()) },
            )
            .await;
        for expected in [&b"PRE!"[..], &b"TAIL!!"[..]] {
            let n = peer.recv(&mut rbuf).unwrap();
            assert_eq!(&rbuf[..n], expected);
        }
        assert_eq!(
            peer.recv(&mut rbuf).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );

        // Case 3: WouldBlock + writable timeout aborts batch after a single wait (no N * 5s stall).
        let waits = Cell::new(0usize);
        let calls = Cell::new(0usize);
        outer
            .send_batches(
                b"AABBCCDD",
                &[2, 2, 2, 2],
                |_| {
                    calls.set(calls.get() + 1);
                    Err(io::Error::from(io::ErrorKind::WouldBlock))
                },
                || async {
                    waits.set(waits.get() + 1);
                    std::future::pending::<()>().await;
                    Ok(())
                },
            )
            .await;
        assert_eq!(calls.get(), 1);
        assert_eq!(waits.get(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn send_batches_reports_abandoned_suffix_without_offering_next_batch() {
        use std::cell::Cell;

        let (peer, outer) = batch_peer().await;
        let dest = peer.local_addr().unwrap();
        let dest_sockaddr = SockAddr::from(dest);
        let sock = outer.socket.get_ref();

        // Exact reproducer: 32 x 96B + 1 x 128B (33 packets, non-GSO).
        let mut lens = vec![96u32; 32];
        lens.push(128);
        let total_bytes: usize = lens.iter().map(|&n| n as usize).sum();
        let mut buf = vec![0u8; total_bytes];
        for (idx, b) in buf.iter_mut().enumerate() {
            *b = (idx % 251) as u8;
        }

        // Case 1a: WouldBlock + wait_writable EMFILE -> #33 never offered, entire 0..33 aborted.
        let mut offered_lens = Vec::new();
        let outcome = outer
            .send_batches(
                &buf,
                &lens,
                |batch| {
                    offered_lens.extend(batch.iter().map(|s| s.len()));
                    Err(io::Error::from(io::ErrorKind::WouldBlock))
                },
                emfile,
            )
            .await;
        assert_eq!(offered_lens, vec![96; 32]);
        assert_eq!(
            outcome,
            aborted(0, 33, io::Error::from_raw_os_error(libc::EMFILE))
        );

        // Case 1b: WouldBlock + wait_writable timeout -> #33 never offered, entire 0..33 aborted.
        let mut offered_lens = Vec::new();
        let outcome = outer
            .send_batches(
                &buf,
                &lens,
                |batch| {
                    offered_lens.extend(batch.iter().map(|s| s.len()));
                    Err(io::Error::from(io::ErrorKind::WouldBlock))
                },
                || async {
                    std::future::pending::<()>().await;
                    Ok(())
                },
            )
            .await;
        assert_eq!(offered_lens, vec![96; 32]);
        assert_eq!(
            outcome,
            aborted(0, 33, io::Error::from(io::ErrorKind::TimedOut))
        );

        // Case 1c: Partial prefix Ok(10) then WouldBlock + EMFILE -> prefix 0..10 preserved, 10..33 aborted.
        let step = Cell::new(0usize);
        let mut saw_128 = false;
        let outcome = outer
            .send_batches(
                &buf,
                &lens,
                |batch| {
                    if batch.iter().any(|s| s.len() == 128) {
                        saw_128 = true;
                    }
                    let s = step.get();
                    step.set(s + 1);
                    if s == 0 {
                        Ok(10)
                    } else {
                        Err(io::Error::from(io::ErrorKind::WouldBlock))
                    }
                },
                emfile,
            )
            .await;
        assert!(!saw_128, "#33 must not be offered after abandonment");
        assert_eq!(
            outcome,
            aborted(10, 33, io::Error::from_raw_os_error(libc::EMFILE))
        );

        // Case 1d: Ordinary per-packet EMSGSIZE on #1 followed by successful suffix (including #33).
        let first = Cell::new(true);
        let outcome = outer
            .send_batches(
                &buf,
                &lens,
                |batch| {
                    if first.replace(false) {
                        Err(io::Error::from_raw_os_error(libc::EMSGSIZE))
                    } else {
                        let mut no_gso = false;
                        outer.backend.send(sock, &dest_sockaddr, batch, &mut no_gso)
                    }
                },
                || async { Ok(()) },
            )
            .await;
        assert_eq!(outcome, SendOutcome::Completed);
        let mut recv = [0u8; 256];
        let mut received_lens = Vec::new();
        while let Ok(n) = peer.recv(&mut recv) {
            received_lens.push(n);
        }
        assert_eq!(received_lens.len(), 32);
        assert_eq!(received_lens.last(), Some(&128));

        // Case 1e: send_one reports WouldBlock + EMFILE/TimedOut as aborted, ordinary EMSGSIZE as completed.
        assert_eq!(
            outer
                .send_one(
                    &buf[..128],
                    |_| Err(io::Error::from(io::ErrorKind::WouldBlock)),
                    emfile,
                )
                .await,
            aborted(0, 1, io::Error::from_raw_os_error(libc::EMFILE))
        );
        assert_eq!(
            outer
                .send_one(
                    &buf[..128],
                    |_| Err(io::Error::from_raw_os_error(libc::EMSGSIZE)),
                    || async { Ok(()) },
                )
                .await,
            SendOutcome::Completed
        );

        // Case 1f: send_runs aborts unattempted suffix on wait_writable EMFILE.
        let mut run_calls = 0usize;
        let mut gso = true;
        let outcome = match outer
            .send_runs(
                &buf,
                &lens,
                &mut gso,
                |_, _, _| {
                    run_calls += 1;
                    Err(io::Error::from(io::ErrorKind::WouldBlock))
                },
                emfile,
            )
            .await
        {
            RunOutcome::Done(outcome) => outcome,
            RunOutcome::Downgraded { .. } => panic!("unexpected downgrade on WouldBlock"),
        };
        assert_eq!(
            run_calls, 1,
            "subsequent GSO run must not be attempted after EMFILE"
        );
        assert_eq!(
            outcome,
            aborted(0, 33, io::Error::from_raw_os_error(libc::EMFILE))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn mid_buffer_gso_downgrade_hands_remaining_entries_to_send_batches() {
        let (_peer, outer) = batch_peer().await;

        // Build exact Verifier Round 3 buffer: [80, 80] + [96; 33] (35 entries, each tagged with its index).
        let mut lens = vec![80u32; 2];
        lens.extend(std::iter::repeat_n(96u32, 33));
        let mut buf = Vec::with_capacity(2 * 80 + 33 * 96);
        for (idx, &len) in lens.iter().enumerate() {
            let start = buf.len();
            buf.resize(start + len as usize, idx as u8);
        }

        // Case A: run 1 (2x80) downgrades on EINVAL and fallback accepts 2x80; remaining [96; 33]
        // goes straight to send_batches where the first 32x96 hits ECONNREFUSED. Entry #35 (idx 34)
        // MUST be offered, never silently skipped.
        let mut gso = true;
        let mut gso_calls = 0usize;
        let mut batch_calls = 0usize;
        let offered_indices = std::cell::RefCell::new(Vec::new());
        let outcome = outer
            .send_all_with(
                &buf,
                &lens,
                &mut gso,
                |_| unreachable!("multi-packet buffer"),
                |slab, stride, gso_flag| {
                    gso_calls += 1;
                    assert_eq!((slab.len(), stride), (160, 80));
                    // Simulate UDP_SEGMENT -> EINVAL downgrade followed by fallback sendmmsg Ok(2).
                    *gso_flag = false;
                    let mut out = offered_indices.borrow_mut();
                    for chunk in slab.chunks(usize::from(stride)) {
                        out.push(chunk[0]);
                    }
                    Ok(2)
                },
                |batch| {
                    batch_calls += 1;
                    if batch_calls == 1 {
                        assert_eq!(batch.len(), MAX_SEND);
                        return Err(io::Error::from_raw_os_error(libc::ECONNREFUSED));
                    }
                    let mut out = offered_indices.borrow_mut();
                    for pkt in batch {
                        out.push(pkt[0]);
                    }
                    Ok(batch.len())
                },
                || async { Ok(()) },
            )
            .await;
        assert!(!gso);
        assert_eq!(gso_calls, 1, "subsequent runs must not re-enter send_runs");
        assert_eq!(outcome, SendOutcome::Completed);
        // Index 2 was the single head failing ECONNREFUSED; indices 0..2 and 3..35 must all be offered.
        let offered = offered_indices.into_inner();
        assert!(
            offered.contains(&34),
            "entry #35 (index 34) must be offered"
        );
        let expected: Vec<u8> = (0u8..2).chain(3u8..35).collect();
        assert_eq!(offered, expected);

        // Case B: same downgrade after 2x80, then send_batches hits WouldBlock + EMFILE.
        // Aborted range must be translated by +2 to cover (2, 35), including index 34 (#35).
        let mut gso = true;
        let mut saw_index_34 = false;
        let outcome = outer
            .send_all_with(
                &buf,
                &lens,
                &mut gso,
                |_| unreachable!("multi-packet buffer"),
                |_, _, gso_flag| {
                    *gso_flag = false;
                    Ok(2)
                },
                |batch| {
                    if batch.iter().any(|p| p[0] == 34) {
                        saw_index_34 = true;
                    }
                    Err(io::Error::from(io::ErrorKind::WouldBlock))
                },
                emfile,
            )
            .await;
        assert!(!gso);
        assert!(!saw_index_34);
        assert_eq!(
            outcome,
            aborted(2, 35, io::Error::from_raw_os_error(libc::EMFILE))
        );

        // Case C: very first run has 33 entries ([96; 33]), downgrades on EINVAL and its fallback
        // sendmmsg fails with ECONNREFUSED. Only index 0 is skipped; indices 1..33 go to send_batches.
        let lens33 = vec![96u32; 33];
        let mut buf33 = Vec::with_capacity(33 * 96);
        for idx in 0..33u8 {
            buf33.resize(buf33.len() + 96, idx);
        }
        let mut gso = true;
        let mut gso_calls = 0usize;
        let mut offered = Vec::new();
        let outcome = outer
            .send_all_with(
                &buf33,
                &lens33,
                &mut gso,
                |_| unreachable!("multi-packet buffer"),
                |_, _, gso_flag| {
                    gso_calls += 1;
                    *gso_flag = false;
                    Err(io::Error::from_raw_os_error(libc::ECONNREFUSED))
                },
                |batch| {
                    for pkt in batch {
                        offered.push(pkt[0]);
                    }
                    Ok(batch.len())
                },
                || async { Ok(()) },
            )
            .await;
        assert!(!gso);
        assert_eq!(gso_calls, 1);
        assert_eq!(outcome, SendOutcome::Completed);
        assert_eq!(offered, (1u8..33).collect::<Vec<_>>());

        // Case D: very first run has 33 entries, downgrades on EINVAL and fallback accepts 32 (MAX_SEND).
        // Index 32 must be handed to send_batches (not re-entered into send_runs).
        let mut gso = true;
        let mut gso_calls = 0usize;
        let mut batch_offered = Vec::new();
        let outcome = outer
            .send_all_with(
                &buf33,
                &lens33,
                &mut gso,
                |_| unreachable!("multi-packet buffer"),
                |_, _, gso_flag| {
                    gso_calls += 1;
                    *gso_flag = false;
                    Ok(MAX_SEND)
                },
                |batch| {
                    for pkt in batch {
                        batch_offered.push(pkt[0]);
                    }
                    Ok(batch.len())
                },
                || async { Ok(()) },
            )
            .await;
        assert!(!gso);
        assert_eq!(gso_calls, 1);
        assert_eq!(outcome, SendOutcome::Completed);
        assert_eq!(batch_offered, vec![32]);

        // Case E: very first run downgrades and fallback hits WouldBlock + EMFILE -> aborts (0, 33).
        let mut gso = true;
        let outcome = outer
            .send_all_with(
                &buf33,
                &lens33,
                &mut gso,
                |_| unreachable!("multi-packet buffer"),
                |_, _, gso_flag| {
                    *gso_flag = false;
                    Err(io::Error::from(io::ErrorKind::WouldBlock))
                },
                |_| panic!("must not reach send_batches after EMFILE"),
                emfile,
            )
            .await;
        assert!(!gso);
        assert_eq!(
            outcome,
            aborted(0, 33, io::Error::from_raw_os_error(libc::EMFILE))
        );
    }
}
