use std::io;
use std::os::fd::AsFd;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use super::{CarrierSample, CarrierSampler, TransportQuality};

/// Lives with the physical I/O owner, never with a logical mux stream.
#[derive(Debug, Default)]
pub(crate) struct TcpPressure {
    sampler: Option<CarrierSampler>,
    last_sample: Option<Instant>,
}

impl TcpPressure {
    pub(crate) fn new(socket: &TcpStream) -> Self {
        let sampler = TransportQuality::current().and_then(|quality| {
            let peer = socket.peer_addr().ok()?;
            Some(CarrierSampler::new(
                quality,
                peer.ip().to_canonical().is_ipv6(),
            ))
        });
        Self {
            sampler,
            last_sample: None,
        }
    }

    pub(crate) fn observe(&mut self, socket: &TcpStream) {
        if let Some((sampler, now)) = self.due(Instant::now) {
            sampler.observe(read_sample(socket, now));
        }
    }

    fn due(&mut self, now: impl FnOnce() -> Instant) -> Option<(&mut CarrierSampler, Instant)> {
        let sampler = self.sampler.as_mut()?;
        if !sampler.quality.is_enabled() {
            sampler.reset();
            return None;
        }
        let now = now();
        if self
            .last_sample
            .is_some_and(|last| now.saturating_duration_since(last) < Duration::from_secs(1))
        {
            return None;
        }
        self.last_sample = Some(now);
        Some((sampler, now))
    }
}

#[cfg(test)]
impl TcpPressure {
    /// The socket sample the carrier sampler holds as its baseline; `None`
    /// without a sampler or before the first sample.
    pub(crate) fn delivered_sample(&self) -> Option<CarrierSample> {
        self.sampler.as_ref()?.previous
    }
}

/// The observer is dormant through TLS/REALITY authentication and has no I/O
/// authority: it neither owns another descriptor nor changes a poll result.
#[derive(Debug)]
pub(crate) struct ObservedTcp {
    pub(crate) inner: TcpStream,
    pub(crate) pressure: TcpPressure,
    pub(crate) active: bool,
}

impl std::os::fd::AsFd for ObservedTcp {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.inner.as_fd()
    }
}

impl ObservedTcp {
    pub(crate) fn new(inner: TcpStream) -> Self {
        let pressure = TcpPressure::new(&inner);
        Self {
            inner,
            pressure,
            active: false,
        }
    }

    pub(crate) fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        self.inner.peer_addr().ok()
    }

    pub(crate) fn activate(&mut self) {
        self.active = true;
        self.pressure.observe(&self.inner);
    }

    fn observe(&mut self) {
        self.raw_parts().1.observe();
    }

    /// Lends the socket to a relay that bypasses this wrapper's I/O while
    /// keeping its pressure sampler attached to the same carrier.
    pub(crate) fn raw_parts(&mut self) -> (&TcpStream, RawObserver<'_>) {
        let Self {
            inner,
            pressure,
            active,
        } = self;
        (
            inner,
            RawObserver {
                socket: inner,
                pressure,
                active: *active,
            },
        )
    }
}

/// Pressure sampling for I/O performed directly on a lent [`ObservedTcp`] socket.
pub struct RawObserver<'a> {
    socket: &'a TcpStream,
    pressure: &'a mut TcpPressure,
    active: bool,
}

impl RawObserver<'_> {
    /// Call after the lent socket made progress; sampling keeps its one-second gate.
    pub fn observe(&mut self) {
        if self.active {
            self.pressure.observe(self.socket);
        }
    }
}

impl AsyncRead for ObservedTcp {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let result = Pin::new(&mut this.inner).poll_read(cx, buf);
        if matches!(&result, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            this.observe();
        }
        result
    }
}

impl AsyncWrite for ObservedTcp {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write(cx, buf);
        if matches!(&result, Poll::Ready(Ok(n)) if *n > 0) {
            this.observe();
        }
        result
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        if matches!(&result, Poll::Ready(Ok(n)) if *n > 0) {
            this.observe();
        }
        result
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

fn unknown_sample(at: Instant) -> CarrierSample {
    CarrierSample {
        at,
        rtt: None,
        snd_mss: None,
        advmss: None,
        acknowledged: None,
        transmitted: None,
        lost: None,
        lost_bytes: None,
        tx_bytes: None,
        rx_bytes: None,
        tx_datagrams: None,
        rx_datagrams: None,
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn read_sample(_socket: &impl AsFd, at: Instant) -> CarrierSample {
    unknown_sample(at)
}

#[cfg(target_os = "linux")]
pub(crate) fn established_rtt(socket: &TcpStream) -> Option<Duration> {
    read_sample(socket, Instant::now()).rtt
}

#[cfg(target_os = "linux")]
pub(crate) fn read_sample(socket: &impl AsFd, at: Instant) -> CarrierSample {
    use std::os::fd::AsRawFd;

    // SAFETY: tcp_info is a C integer-only struct with a valid zero value. The
    // borrowed fd cannot outlive this synchronous call or race owner teardown.
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of_val(&info) as libc::socklen_t;
    let fd = socket.as_fd();
    // SAFETY: both writable pointers cover their declared sizes, getsockopt
    // respects the supplied capacity, and no pointer or fd escapes this call.
    let result = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&mut info as *mut libc::tcp_info).cast(),
            &mut length,
        )
    };
    if result != 0 {
        return unknown_sample(at);
    }
    sample_from_info(&info, length as usize, at)
}

#[cfg(target_os = "linux")]
fn sample_from_info(info: &libc::tcp_info, length: usize, at: Instant) -> CarrierSample {
    macro_rules! field {
        ($field:ident) => {
            (length
                >= std::mem::offset_of!(libc::tcp_info, $field)
                    + std::mem::size_of_val(&info.$field))
            .then_some(info.$field)
        };
    }
    // Linux TCP_ESTABLISHED is 1; libc does not export the state enum.
    // Closed sockets must not turn the final kernel snapshot into new evidence.
    if field!(tcpi_state) != Some(1) {
        return unknown_sample(at);
    }
    CarrierSample {
        at,
        snd_mss: field!(tcpi_snd_mss),
        advmss: field!(tcpi_advmss),
        rtt: field!(tcpi_rtt)
            .map(u64::from)
            .filter(|rtt| *rtt > 0)
            .map(Duration::from_micros),
        acknowledged: field!(tcpi_bytes_acked),
        transmitted: field!(tcpi_data_segs_out).map(u64::from),
        lost: field!(tcpi_total_retrans).map(u64::from),
        lost_bytes: field!(tcpi_bytes_retrans),
        tx_bytes: field!(tcpi_bytes_sent),
        rx_bytes: field!(tcpi_bytes_received),
        tx_datagrams: None,
        rx_datagrams: None,
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests;

#[cfg(any(target_os = "linux", target_os = "android", feature = "rprx"))]
mod mailbox {
    use super::*;
    use crate::transport_quality::PressureReason;
    use std::sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    };

    // The producer pauses sampling while the reader owes a report. Never replace
    // an undispatched episode, even when completion stalls across dedup windows.
    pub struct PressureMailbox {
        sink: Option<(Arc<TransportQuality>, bool)>,
        origin: Instant,
        event: AtomicU64,
    }

    impl PressureMailbox {
        pub fn dispatch(&self) {
            let event = self.event.swap(0, Ordering::Acquire);
            let reason = match event & 3 {
                1 => PressureReason::Rtt,
                2 => PressureReason::Loss,
                3 => PressureReason::Both,
                _ => return,
            };
            let (quality, ipv6) = self.sink.as_ref().unwrap();
            quality.report(
                *ipv6,
                reason,
                self.origin + Duration::from_nanos(event >> 2),
            );
        }
    }

    impl TcpPressure {
        pub(crate) fn mailbox(&self) -> PressureMailbox {
            PressureMailbox {
                sink: self.sampler.as_ref().map(|s| (s.quality.clone(), s.ipv6)),
                origin: Instant::now(),
                event: AtomicU64::new(0),
            }
        }

        pub(crate) fn publish(
            &mut self,
            mailbox: &PressureMailbox,
            at: Instant,
            sample: impl FnOnce() -> CarrierSample,
        ) -> bool {
            if mailbox.event.load(Ordering::Relaxed) != 0 {
                return false;
            }
            let Some((sampler, now)) = self.due(|| at) else {
                return false;
            };
            let Some(reason) = sampler.detect(sample()) else {
                return false;
            };
            let ns = now.saturating_duration_since(mailbox.origin).as_nanos() as u64;
            mailbox
                .event
                .store((ns << 2) | (reason as u64 + 1), Ordering::Release);
            true
        }
    }
}
#[cfg(any(target_os = "linux", target_os = "android", feature = "rprx"))]
pub use mailbox::PressureMailbox;
