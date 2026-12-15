//! Marked outer UDP socket with batched receive and segmented ciphertext runs.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use honk_io::udp::{BackendKind, Buffer, MAX_RECEIVE};
use parking_lot::Mutex;

use socket2::SockAddr;
use tokio::io::Interest;

/// Messages per `recvmmsg`; with GRO each may carry up to 64 datagrams.
pub(super) const RX_MSGS: usize = MAX_RECEIVE;
/// Kernel UDP GSO limits a send to 64 segments and 65535 payload bytes.
const MAX_GSO_SEGMENTS: usize = honk_netstack::MAX_USO_TX;
const MAX_GSO_BYTES: usize = 65_000;
/// A stuck socket drops the batch instead of freezing the driver: this is UDP.
const WRITABLE_TIMEOUT: Duration = Duration::from_secs(5);
const DROP_LOG_INTERVAL: Duration = Duration::from_secs(30);

pub(super) struct OuterUdp {
    socket: tokio::net::UdpSocket,
    backend: BackendKind,
    gro: bool,
    gso: AtomicBool,
    v6: bool,
    drop_log: DropLog,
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

/// Receive scratch reused for the tunnel's lifetime.
pub(super) struct RxBatch {
    pub(super) bufs: [Buffer; RX_MSGS],
}

impl RxBatch {
    pub(super) fn new(socket: &OuterUdp, mtu: u16) -> Self {
        let len = if socket.gro {
            usize::from(u16::MAX)
        } else {
            (usize::from(mtu) + 64).clamp(2048, usize::from(u16::MAX))
        };
        Self {
            bufs: std::array::from_fn(|_| Buffer::new(len)),
        }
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
                Err(error) if crate::util::socket_protection_refused(&error) => return Err(error),
                Err(_) => None,
            }
        } else {
            None
        };
        let (std_socket, v6) = match v6_socket {
            Some(socket) => (socket, true),
            None => (crate::util::marked_udp_socket(v4_any).await?, false),
        };
        grow_rcvbuf(&std_socket, rcvbuf.min(RCVBUF_CAP));
        let socket = tokio::net::UdpSocket::from_std(std_socket)?;
        let backend = BackendKind::Epoll;
        let gro = backend.enable_gro(&socket).is_ok();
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

    pub(super) async fn readable(&self) -> io::Result<()> {
        self.socket.readable().await
    }

    /// Returns the number of filled messages in `batch`.
    pub(super) fn try_recv(&self, batch: &mut RxBatch) -> io::Result<usize> {
        self.socket.try_io(Interest::READABLE, || {
            self.backend.receive(&self.socket, &mut batch.bufs)
        })
    }

    /// Sends back-to-back ciphertexts (`lens` are their sizes), grouping runs of equal size into
    /// GSO sends. Failures drop only the run they hit.
    pub(super) async fn send_all(
        &self,
        dst: SocketAddr,
        buf: &[u8],
        lens: &[u32],
        observe: impl Fn(crate::socket_error::PhysicalSocketError),
    ) {
        // A dual-stack socket addresses IPv4 peers by their mapped address.
        let dst = match dst {
            SocketAddr::V4(v4) if self.v6 => {
                SocketAddr::new(v4.ip().to_ipv6_mapped().into(), v4.port())
            }
            dst => dst,
        };
        let peer = SockAddr::from(dst);
        let mut gso = self.gso.load(Ordering::Relaxed);
        self.send_runs(
            buf,
            lens,
            |slab, stride| {
                self.socket.try_io(Interest::WRITABLE, || {
                    let enabled = gso;
                    let sent =
                        self.backend
                            .send_segmented(&self.socket, &peer, slab, stride, &mut gso);
                    if enabled && !gso {
                        self.gso.store(false, Ordering::Relaxed);
                    }
                    sent.inspect_err(|e| {
                        if let Some(fact) =
                            crate::socket_error::PhysicalSocketError::from_syscall(dst.ip(), e)
                        {
                            observe(fact);
                        }
                    })
                })
            },
            || self.socket.writable(),
        )
        .await;
    }

    async fn send_runs<F: Future<Output = io::Result<()>>>(
        &self,
        buf: &[u8],
        lens: &[u32],
        mut submit: impl FnMut(&[u8], u16) -> io::Result<usize>,
        writable: impl Fn() -> F,
    ) {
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
                let error = match submit(&buf[off..end], seg as u16) {
                    Ok(k) if k == j - i => break,
                    Ok(k) => {
                        off += lens[i..i + k].iter().map(|&n| n as usize).sum::<usize>();
                        i += k;
                        continue;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        match tokio::time::timeout(WRITABLE_TIMEOUT, writable()).await {
                            Ok(Ok(())) => continue,
                            Ok(Err(e)) => e,
                            Err(_) => io::ErrorKind::TimedOut.into(),
                        }
                    }
                    Err(e) => e,
                };
                if let Some(suppressed) = self.drop_log.admit(Instant::now()) {
                    tracing::debug!(%error, suppressed, "WireGuard outer send dropped");
                }
                break;
            }
            off = end;
            i = j;
        }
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
            outer
                .send_runs(
                    &slab,
                    &lens,
                    |part, stride| {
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
        assert!(!socket2::SockRef::from(&outer.socket).only_v6().unwrap());
        let source = SocketAddr::from(([127, 0, 0, 1], outer.socket.local_addr().unwrap().port()));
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
        let (n, from) =
            tokio::time::timeout(Duration::from_secs(1), outer.socket.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&buf[..n], b"!");
        assert_eq!(from.ip().to_canonical(), dest.ip());
        assert_eq!(from.port(), dest.port());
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
        let port = outer.socket.local_addr().unwrap().port();
        // Nothing drains while the burst lands, like an owner busy with other work: ~20 MB of
        // datagram accounting, more than the 8 MiB request every marked socket starts with and
        // well inside the cap.
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let payload = [0x5a_u8; 1200];
        for _ in 0..BURST {
            sender.send_to(&payload, ("127.0.0.1", port)).unwrap();
        }
        outer.readable().await.unwrap();
        let mut batch = RxBatch::new(&outer, 1420);
        let mut received = 0;
        loop {
            match outer.try_recv(&mut batch) {
                Ok(n) => {
                    received += batch.bufs[..n]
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
}
