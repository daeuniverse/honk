use std::fmt::Debug;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::task::{Context, Poll};

use super::AsyncReadWrite;

pub(super) mod frames;
mod operation;
pub use operation::PacketOperation;

pub type PacketAuthority<'a> = Option<&'a (dyn Fn() -> bool + Send + Sync)>;

pub(crate) async fn while_current<T>(
    current: PacketAuthority<'_>,
    operation: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    let Some(current) = current else {
        return operation.await;
    };
    let mut operation = std::pin::pin!(operation);
    std::future::poll_fn(|cx| {
        if current() {
            operation.as_mut().poll(cx)
        } else {
            Poll::Ready(Err(super::PacketRejection::Cancelled.into()))
        }
    })
    .await
}

/// A checked first packet retains its original selection authority through handoff.
#[derive(Clone, Copy)]
pub struct PacketSend<'a> {
    pub destination: Option<(SocketAddr, Option<&'a str>)>,
    pub data: &'a [u8],
    pub confirmed: bool,
    pub admitted: Option<&'a AtomicBool>,
    pub current: Option<&'a (dyn Fn() -> bool + Send + Sync)>,
}

impl<'a> PacketSend<'a> {
    pub(super) fn refusal(&self, supports_checked: bool) -> Option<super::PacketRejection> {
        let current = self.current?;
        if !supports_checked {
            Some(super::PacketRejection::Policy)
        } else {
            (!current()).then_some(super::PacketRejection::Cancelled)
        }
    }

    pub(super) fn target(
        self,
        addr: SocketAddr,
        domain: Option<&'a str>,
    ) -> (SocketAddr, Option<&'a str>) {
        self.destination.unwrap_or((addr, domain))
    }

    pub(super) fn poll_atomic(
        self,
        cx: &mut Context<'_>,
        io: &dyn AtomicDatagrams,
        target: SocketAddr,
        domain: Option<&str>,
    ) -> Poll<io::Result<()>> {
        if self.current.is_some_and(|authority| !authority()) {
            return Poll::Ready(Err(super::PacketRejection::Cancelled.into()));
        }
        let n = std::task::ready!(io.poll_send_batch(cx, target, domain, &[self.data])).map_err(
            |e| match e {
                BatchSendError::Io(e) => e,
                BatchSendError::Fragmented => io::Error::new(io::ErrorKind::Unsupported, e),
            },
        )?;
        assert_eq!(n, 1, "invalid atomic UDP prefix");
        if let Some(admitted) = self.admitted {
            admitted.store(true, std::sync::atomic::Ordering::Release);
        }
        Poll::Ready(Ok(()))
    }

    fn fixed(data: &'a [u8], confirmed: bool) -> Self {
        Self {
            destination: None,
            data,
            confirmed,
            admitted: None,
            current: None,
        }
    }
}

#[expect(
    clippy::large_enum_variant,
    reason = "stateful sends must remain allocation-free across Pending"
)]
pub enum SendUdpFuture<'a> {
    Atomic(
        &'a dyn AtomicDatagrams,
        SocketAddr,
        Option<&'a str>,
        PacketSend<'a>,
    ),
    Stateful(PacketOperation<'a, io::Result<()>>),
    Rejected(super::PacketRejection),
}

impl<'a> SendUdpFuture<'a> {
    pub fn stateful(op: impl Future<Output = io::Result<()>> + Send + 'a) -> Self {
        Self::Stateful(PacketOperation::new(op))
    }
}

impl Future for SendUdpFuture<'_> {
    type Output = io::Result<()>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // SAFETY: inline operations stay pinned in their variant; no arm is moved or replaced.
        match unsafe { self.get_unchecked_mut() } {
            Self::Stateful(op) => unsafe { Pin::new_unchecked(op) }.poll(cx),
            Self::Rejected(reason) => Poll::Ready(Err((*reason).into())),
            Self::Atomic(io, target, domain, send) => send.poll_atomic(cx, *io, *target, *domain),
        }
    }
}

/// Snapshot identifying one asynchronous QUIC packet send.
///
/// The token binds completion to the ACK epoch and packet counts observed
/// before the send. A cancelled send is completed as a failure by
/// [`QuicSendAttempt`] so it cannot leave a phantom path wait.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct QuicSendToken {
    pub(crate) ack_epoch: u64,
    pub(crate) ack_baseline: u64,
    pub(crate) sent_baseline: u64,
    active: bool,
}

impl QuicSendToken {
    pub(crate) const INACTIVE: Self = Self {
        ack_epoch: 0,
        ack_baseline: 0,
        sent_baseline: 0,
        active: false,
    };

    pub(crate) fn new(ack_epoch: u64, ack_baseline: u64, sent_baseline: u64) -> Self {
        Self {
            ack_epoch,
            ack_baseline,
            sent_baseline,
            active: true,
        }
    }

    pub(crate) fn is_active(self) -> bool {
        self.active
    }
}

/// Completes one asynchronous QUIC packet send exactly once.
#[must_use]
pub struct QuicSendAttempt<'a> {
    transport: &'a dyn PacketTransport,
    token: QuicSendToken,
    completed: bool,
}

impl<'a> QuicSendAttempt<'a> {
    pub fn new(transport: &'a dyn PacketTransport) -> Self {
        Self {
            token: transport.record_quic_send_started(),
            transport,
            completed: false,
        }
    }

    /// Whether this attempt tracks an ACK baseline; non-QUIC transports hand
    /// out an inactive token that never outlives its send.
    pub fn is_active(&self) -> bool {
        self.token.is_active()
    }

    pub fn success(mut self) {
        self.completed = true;
        self.transport.record_quic_send_success(self.token);
    }

    pub fn timeout(mut self) {
        self.completed = true;
        self.transport.record_quic_send_timeout(self.token);
    }

    pub fn failure(mut self) {
        self.completed = true;
        self.transport.record_quic_send_failure(self.token);
    }
}

impl Drop for QuicSendAttempt<'_> {
    fn drop(&mut self) {
        if !self.completed && self.token.is_active() {
            self.transport.record_quic_send_failure(self.token);
        }
    }
}

/// Framed UDP packet transport — the production UDP contract. Native UDP
/// protocols wrap a real `UdpSocket`; tunnel protocols implement their
/// framing directly on the tunnel instead of bouncing datagrams through a
/// loopback socket pair (extra FD + 1–2 copies per packet).
pub trait PacketTransport: Send + Sync + Debug {
    /// The relay target a flow reports as its destination.
    fn relay_addr(&self) -> SocketAddr;
    /// Whether server-carried metadata may authoritatively name a logical
    /// reply source before the endpoint has observed its first response.
    fn allows_full_cone_replies(&self) -> bool {
        false
    }
    /// Present only when sends can name an independent wire destination.
    fn multi_target(&self) -> Option<&dyn MultiTargetTransport> {
        None
    }
    /// Whether a cancelled frame write has torn this transport's reliable
    /// stream, so every later send fails with [`super::FrameInterrupted`].
    fn frame_stream_torn(&self) -> bool {
        false
    }
    /// Maximum application datagram the carrier can accept for its relay target.
    fn max_payload_size(&self) -> u16 {
        65_507
    }
    fn quic_path(&self) -> Option<crate::quic::QuicPathRef<'_>> {
        None
    }
    /// Per-packet send deadline. QUIC transports derive this from SRTT;
    /// non-QUIC transports retain the five-second driver default.
    fn send_timeout(&self) -> std::time::Duration {
        self.quic_path()
            .map_or(std::time::Duration::from_secs(5), |p| p.0.send_timeout())
    }
    /// Capture the ACK baseline before an asynchronous QUIC send begins.
    fn record_quic_send_started(&self) -> QuicSendToken {
        self.quic_path()
            .map_or(QuicSendToken::INACTIVE, |p| p.0.record_send_started(p.1))
    }
    /// Record a packet accepted by the QUIC transport; the path watchdog
    /// waits for its ACK before declaring a black hole.
    fn record_quic_send_success(&self, token: QuicSendToken) {
        if let Some(path) = self.quic_path() {
            path.0.record_send_success(token, path.1);
        }
    }
    /// Record a QUIC packet wait that reached its deadline.
    fn record_quic_send_timeout(&self, token: QuicSendToken) {
        if let Some(path) = self.quic_path()
            && path.0.record_send_timeout(token, path.1)
        {
            crate::quic::record_quic_send_timeout();
        }
    }
    /// Record a non-timeout send failure so a failed send cannot arm a path wait.
    fn record_quic_send_failure(&self, token: QuicSendToken) {
        if let Some(path) = self.quic_path() {
            path.0.record_send_failure(token);
        }
    }
    /// A watchdog-confirmed stall, not a later close or an unrelated stream error.
    fn quic_stall_episode(&self) -> Option<u64> {
        self.quic_path().and_then(|path| path.0.stall_episode())
    }
    /// A local size refusal leaves the carrier ready for the next datagram.
    fn size_rejection_is_packet_local(&self) -> bool {
        false
    }
    /// Whether a driver send deadline is packet-local congestion rather than
    /// evidence that the tunnel died. Stream-framed transports keep the safe
    /// default of `false`; atomic datagram/QUIC waits opt in.
    fn send_timeout_is_congestion(&self) -> bool {
        false
    }
    fn start_send<'a>(&'a self, send: PacketSend<'a>) -> SendUdpFuture<'a>;

    fn send_packet<'a>(&'a self, data: &'a [u8]) -> SendUdpFuture<'a> {
        self.start_send(PacketSend::fixed(data, false))
    }

    fn send_packet_confirmed<'a>(&'a self, data: &'a [u8]) -> SendUdpFuture<'a> {
        self.start_send(PacketSend::fixed(data, true))
    }

    fn send_packet_checked<'a>(
        &'a self,
        data: &'a [u8],
        current: &'a (dyn Fn() -> bool + Send + Sync),
    ) -> SendUdpFuture<'a> {
        self.start_send(PacketSend {
            current: Some(current),
            ..PacketSend::fixed(data, true)
        })
    }
    fn receive<'a>(&'a self, slots: PacketSlots<'a>) -> RecvUdpFuture<'a>;
    fn recv_packet<'a>(&'a self, buf: &'a mut [u8]) -> RecvPacket<'a> {
        RecvPacket(self.receive(PacketSlots::One(buf)))
    }
    fn recv_packets<'a>(&'a self, slots: &'a mut [DatagramSlot]) -> RecvDatagrams<'a> {
        use futures_util::FutureExt;
        let n = slots.len().min(MAX_NATIVE_DATAGRAMS);
        self.receive(PacketSlots::Batch(&mut slots[..n]))
            .map(|r| r.map(|(n, _)| n))
    }
    /// Split a funded tier between caller slots and transport-owned receive slabs.
    /// Keep a credit reference for as long as transport buffers outlive their receiver.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn receive_batch_width(
        &self,
        funded: usize,
        _credit: &Arc<honk_io::udp::BufferCharge>,
    ) -> usize {
        funded
    }
    /// Releases any transport-retained receive slabs/credits when no decoded datagrams
    /// remain buffered. Returns `true` if the caller may drop its receive-slot grants.
    fn release_receive_batch(&self) -> bool {
        true
    }
    /// Only for an immediate nonblocking receive followed by a flush on Pending.
    fn continue_receive_burst(&self) -> bool {
        self.receive_backlog()
    }
    /// A backlog hint, not proof that another complete datagram is ready.
    fn receive_backlog(&self) -> bool {
        false
    }
}

pub struct RecvPacket<'a>(RecvUdpFuture<'a>);

impl Future for RecvPacket<'_> {
    type Output = io::Result<(usize, SocketAddr)>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // SAFETY: the newtype does not move or replace the pinned receive operation.
        unsafe { self.map_unchecked_mut(|op| &mut op.0) }
            .poll_recv_batch(cx)
            .map_ok(|(_, peer)| peer.expect("scalar receive reports its peer"))
    }
}

pub type RecvDatagrams<'a> = futures_util::future::Map<
    RecvUdpFuture<'a>,
    fn(io::Result<ReceivedBatch>) -> io::Result<usize>,
>;

pub enum PacketSlots<'a> {
    One(&'a mut [u8]),
    Batch(&'a mut [DatagramSlot]),
}

pub type ReceivedBatch = (usize, Option<(usize, SocketAddr)>);
pub type RecvUdpFuture<'a> = PacketOperation<'a, io::Result<ReceivedBatch>, 288>;

impl PacketSlots<'_> {
    pub(super) fn len(&self) -> usize {
        match self {
            Self::One(_) => 1,
            Self::Batch(s) => s.len().min(MAX_NATIVE_DATAGRAMS),
        }
    }
    pub(crate) fn split(&mut self) -> io::Result<(&mut [u8], &mut [DatagramSlot])> {
        match self {
            Self::One(buf) => Ok((buf, &mut [])),
            Self::Batch(slots) => {
                let n = slots.len().min(MAX_NATIVE_DATAGRAMS);
                let (first, rest) = slots[..n]
                    .split_first_mut()
                    .ok_or(io::ErrorKind::InvalidInput)?;
                Ok((&mut first.wire, rest))
            }
        }
    }
    pub fn first(&mut self) -> io::Result<&mut [u8]> {
        self.split().map(|(first, _)| first)
    }

    pub fn filled(&mut self, packet: (usize, SocketAddr)) -> ReceivedBatch {
        if let Self::Batch(slots) = self {
            slots[0].packet = Ok(Some((0..packet.0, packet.1)));
        }
        (1, Some(packet))
    }

    pub(super) fn tail(
        &mut self,
        first: (usize, SocketAddr),
        mut take: impl FnMut(&mut [u8]) -> std::io::Result<Option<(usize, SocketAddr)>>,
    ) -> ReceivedBatch {
        let mut result = self.filled(first);
        if let Self::Batch(slots) = self {
            for slot in slots.iter_mut().take(MAX_NATIVE_DATAGRAMS).skip(1) {
                slot.packet = match take(&mut slot.wire) {
                    Ok(Some((len, peer))) => Ok(Some((0..len, peer))),
                    Ok(None) => break,
                    Err(error) => {
                        result.0 += 1;
                        slot.packet = Err(error);
                        break;
                    }
                };
                result.0 += 1;
            }
        }
        result
    }
}

impl RecvUdpFuture<'_> {
    pub fn poll_recv_batch(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<ReceivedBatch>> {
        self.poll(cx)
    }
}

/// One caller-owned wire buffer. A batch preserves each datagram's decode result in arrival order.
#[derive(Debug)]
pub struct DatagramSlot {
    pub wire: Box<[u8]>,
    pub packet: io::Result<Option<(std::ops::Range<usize>, SocketAddr)>>,
}

impl DatagramSlot {
    pub fn new(bytes: usize) -> Self {
        Self {
            wire: vec![0; bytes].into_boxed_slice(),
            packet: Ok(None),
        }
    }
    pub fn take_packet(&mut self) -> io::Result<Option<(&[u8], SocketAddr)>> {
        let Some((range, peer)) = std::mem::replace(&mut self.packet, Ok(None))? else {
            return Ok(None);
        };
        let payload = self.wire.get(range).ok_or(io::ErrorKind::InvalidData)?;
        Ok(Some((payload, peer)))
    }
}

/// Maximum number of datagrams submitted in one native I/O turn.
pub const MAX_NATIVE_DATAGRAMS: usize = 16;
#[derive(Debug, thiserror::Error)]
pub enum BatchSendError {
    /// Nothing was submitted. Resume this application datagram through its stateful sender.
    #[error("head requires multiple datagram frames")]
    Fragmented,
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Atomic same-view datagrams: one serialized sender and one receiver per association.
/// On success the nonempty prefix is committed; Pending and Err commit nothing.
pub trait AtomicDatagrams: Send + Sync {
    fn poll_send_batch(
        &self,
        cx: &mut Context<'_>,
        target: SocketAddr,
        domain: Option<&str>,
        payloads: &[&[u8]],
    ) -> Poll<Result<usize, BatchSendError>>;
}

pub type SourceSendReadiness<'a> =
    futures_util::future::Either<std::future::Ready<bool>, PacketOperation<'a, bool, 192>>;

#[cfg(test)]
impl dyn AtomicDatagrams + '_ {
    pub fn send_one<'a>(
        &'a self,
        target: SocketAddr,
        domain: Option<&'a str>,
        data: &'a [u8],
        admitted: Option<&'a AtomicBool>,
        current: Option<&'a (dyn Fn() -> bool + Send + Sync)>,
    ) -> SendUdpFuture<'a> {
        SendUdpFuture::Atomic(
            self,
            target,
            domain,
            PacketSend {
                destination: Some((target, domain)),
                data,
                confirmed: true,
                admitted,
                current,
            },
        )
    }
}
/// One logical UDP association that can address any destination, the unit a
/// core source scope shares across a client's destinations. Replies must carry
/// the real peer from [`PacketTransport::recv_packet`], never a captured target.
pub trait MultiTargetTransport: PacketTransport {
    /// Keep the echoed port of the dialed name for a hopping QUIC association's source filter.
    fn enable_dialed_domain_reply_ports(&self);

    fn rejects_empty_first_datagram(&self) -> bool {
        false
    }
    fn is_interruption(&self, error: &io::Error) -> bool {
        super::is_frame_interrupted(error)
    }
    fn reuse_attachment(&self) -> Option<Option<SocketAddr>> {
        Some(self.carrier_addr())
    }
    /// This association spent its finite stream budget; a fresh session may replace it.
    fn budget_exhausted(&self) -> bool {
        false
    }
    fn send_usable(&self) -> SourceSendReadiness<'_> {
        futures_util::future::Either::Left(std::future::ready(
            !self.frame_stream_torn() && !self.budget_exhausted(),
        ))
    }

    /// Optional atomic wire I/O; joined stream carriers retain their original send future.
    fn atomic_datagrams(&self) -> Option<&dyn AtomicDatagrams> {
        None
    }
    /// `domain` is the name the flow was dialed by, when any. `confirmed`
    /// requests the first-datagram admission of [`PacketTransport::send_packet_confirmed`];
    /// `admitted` is set once the datagram reached the wire path.
    fn send_to<'a>(
        &'a self,
        target: SocketAddr,
        domain: Option<&'a str>,
        data: &'a [u8],
        confirmed: bool,
        admitted: Option<&'a AtomicBool>,
    ) -> SendUdpFuture<'a> {
        self.start_send(PacketSend {
            destination: Some((target, domain)),
            data,
            confirmed,
            admitted,
            current: None,
        })
    }

    fn send_to_checked<'a>(
        &'a self,
        target: SocketAddr,
        domain: Option<&'a str>,
        data: &'a [u8],
        admitted: Option<&'a AtomicBool>,
        current: &'a (dyn Fn() -> bool + Send + Sync),
    ) -> SendUdpFuture<'a> {
        self.start_send(PacketSend {
            destination: Some((target, domain)),
            data,
            confirmed: true,
            admitted,
            current: Some(current),
        })
    }
    /// Server address reported when a shared association is reused.
    fn carrier_addr(&self) -> Option<SocketAddr> {
        None
    }
}

pub(super) const RETAINED_FRAME_BYTES: usize = 8 * 1024;

/// A jumbo belongs to this send, not to the idle association (including after cancellation).
pub(super) fn frame_storage<'a>(
    retained: &'a mut Vec<u8>,
    jumbo: &'a mut Vec<u8>,
    size: usize,
) -> &'a mut Vec<u8> {
    let (buf, capacity) = if size <= RETAINED_FRAME_BYTES {
        (retained, size.next_power_of_two())
    } else {
        (jumbo, size)
    };
    buf.clear();
    if buf.capacity() < size {
        buf.reserve_exact(capacity);
    }
    buf
}

/// Poison flag of a reliable stream that carries every destination's frames.
///
/// A write cancelled or failed partway leaves a partial frame, so the flag
/// stays set until the frame completes; dropping the guard never clears it.
/// Callers already hold the stream's writer lock, so `begin` is not a CAS.
#[derive(Debug, Default)]
pub(crate) struct FramePoison(AtomicBool);

impl FramePoison {
    /// Fails fast on a torn stream without marking a new write in flight.
    pub(crate) fn check(&self) -> io::Result<()> {
        if self.is_set() {
            return Err(super::FrameInterrupted.into());
        }
        Ok(())
    }

    /// Marks a frame write in flight. From here the write can leave a partial
    /// frame, so the datagram is `admitted`: a later deadline tears the stream
    /// rather than staying packet-local congestion.
    pub(crate) fn begin(&self, admitted: Option<&AtomicBool>) -> io::Result<FrameWrite<'_>> {
        self.check()?;
        self.0.store(true, std::sync::atomic::Ordering::Release);
        if let Some(admitted) = admitted {
            admitted.store(true, std::sync::atomic::Ordering::Release);
        }
        Ok(FrameWrite(&self.0))
    }

    /// The caller serializes the frame writer. TLS can take custody on its
    /// first poll even if it returns Pending. A byte-counting socket or queue
    /// takes custody only when it reports a positive write.
    pub(crate) async fn write_frame<W: tokio::io::AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
        frame: &[u8],
        admitted: Option<&AtomicBool>,
        tls_handoff: Option<bool>,
        current: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> io::Result<()> {
        use std::io::{Error, ErrorKind};
        use tokio::io::AsyncWriteExt;

        let accepted = if let Some(current) = current {
            let tls = tls_handoff.ok_or(super::PacketRejection::Policy)?;
            if !current() {
                return Err(super::PacketRejection::Cancelled.into());
            }
            self.check()?;
            if tls {
                0
            } else {
                let n = std::future::poll_fn(|cx| {
                    if !current() {
                        return Poll::Ready(Err(super::PacketRejection::Cancelled.into()));
                    }
                    Pin::new(&mut *writer).poll_write(cx, frame)
                })
                .await?;
                if n == 0 {
                    return Err(Error::from(ErrorKind::WriteZero));
                }
                n
            }
        } else {
            0
        };
        let write = self.begin(admitted)?;
        writer.write_all(&frame[accepted..]).await?;
        writer.flush().await?;
        write.complete();
        Ok(())
    }

    pub(crate) fn is_set(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::Acquire)
    }
}

#[must_use]
pub(crate) struct FrameWrite<'a>(&'a AtomicBool);

impl FrameWrite<'_> {
    pub(crate) fn complete(self) {
        self.0.store(false, std::sync::atomic::Ordering::Release);
    }
}

pub(crate) trait MuxSession: crate::session::ManagedSession + Sized + 'static {
    type Stream: AsyncReadWrite + 'static;
    type Packet: PacketTransport + 'static;

    fn open_stream(
        self: Arc<Self>,
        permit: crate::session::SessionPermit<Self>,
        target: SocketAddr,
        target_domain: Option<&str>,
    ) -> impl Future<Output = Result<Self::Stream, crate::session::OpenError>> + Send;

    fn open_packet(
        self: Arc<Self>,
        permit: crate::session::SessionPermit<Self>,
        target: SocketAddr,
        target_domain: Option<&str>,
    ) -> impl Future<Output = Result<Arc<Self::Packet>, crate::session::OpenError>> + Send;
}

struct RuntimeOwnedPacketTransport<T> {
    inner: Arc<dyn PacketTransport>,
    _owner: T,
}

impl<T> std::fmt::Debug for RuntimeOwnedPacketTransport<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimeOwnedPacketTransport")
            .finish_non_exhaustive()
    }
}

impl<T: Send + Sync> PacketTransport for RuntimeOwnedPacketTransport<T> {
    fn relay_addr(&self) -> SocketAddr {
        self.inner.relay_addr()
    }
    fn multi_target(&self) -> Option<&dyn MultiTargetTransport> {
        self.inner.multi_target()
    }
    fn frame_stream_torn(&self) -> bool {
        self.inner.frame_stream_torn()
    }
    fn size_rejection_is_packet_local(&self) -> bool {
        self.inner.size_rejection_is_packet_local()
    }
    fn max_payload_size(&self) -> u16 {
        self.inner.max_payload_size()
    }
    fn allows_full_cone_replies(&self) -> bool {
        self.inner.allows_full_cone_replies()
    }
    fn quic_path(&self) -> Option<crate::quic::QuicPathRef<'_>> {
        self.inner.quic_path()
    }
    fn send_timeout(&self) -> std::time::Duration {
        self.inner.send_timeout()
    }
    fn record_quic_send_started(&self) -> QuicSendToken {
        self.inner.record_quic_send_started()
    }
    fn record_quic_send_success(&self, token: QuicSendToken) {
        self.inner.record_quic_send_success(token);
    }
    fn record_quic_send_timeout(&self, token: QuicSendToken) {
        self.inner.record_quic_send_timeout(token);
    }
    fn record_quic_send_failure(&self, token: QuicSendToken) {
        self.inner.record_quic_send_failure(token);
    }
    fn quic_stall_episode(&self) -> Option<u64> {
        self.inner.quic_stall_episode()
    }
    fn send_timeout_is_congestion(&self) -> bool {
        self.inner.send_timeout_is_congestion()
    }

    fn start_send<'a>(&'a self, send: PacketSend<'a>) -> SendUdpFuture<'a> {
        self.inner.start_send(send)
    }

    fn receive<'a>(&'a self, slots: PacketSlots<'a>) -> RecvUdpFuture<'a> {
        self.inner.receive(slots)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn receive_batch_width(
        &self,
        funded: usize,
        credit: &Arc<honk_io::udp::BufferCharge>,
    ) -> usize {
        self.inner.receive_batch_width(funded, credit)
    }
    fn release_receive_batch(&self) -> bool {
        self.inner.release_receive_batch()
    }
    fn continue_receive_burst(&self) -> bool {
        self.inner.continue_receive_burst()
    }
    fn receive_backlog(&self) -> bool {
        self.inner.receive_backlog()
    }
}

/// Keeps `owner` alive until after this wrapper drops its inner transport handle.
///
/// Independent inner handles or driver tasks must retain their own owner.
pub fn packet_transport_with_owner<T>(
    transport: Arc<dyn PacketTransport>,
    owner: T,
) -> Arc<dyn PacketTransport>
where
    T: Send + Sync + 'static,
{
    Arc::new(RuntimeOwnedPacketTransport {
        inner: transport,
        _owner: owner,
    })
}

/// A prepared UDP transport that is usable only after its final side effects
/// have been committed. Dropping it without [`Self::commit`] abandons the
/// preparation; protocol-specific resources then clean themselves up via
/// normal RAII. Commit failure drops the transport and returns no value.
pub struct PreparedUdpTransport<T: ?Sized = dyn PacketTransport> {
    commit: Pin<Box<dyn Future<Output = anyhow::Result<Arc<T>>> + Send>>,
}

impl<T: ?Sized> std::fmt::Debug for PreparedUdpTransport<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedUdpTransport")
            .finish_non_exhaustive()
    }
}

impl<T: ?Sized + Send + Sync + 'static> PreparedUdpTransport<T> {
    pub fn new<Fut>(commit: Fut) -> Self
    where
        Fut: Future<Output = anyhow::Result<Arc<T>>> + Send + 'static,
    {
        Self {
            commit: Box::pin(crate::runtime::TaskScope::capture().scope_owned(commit)),
        }
    }
    /// Wrap an already-authoritative ordinary transport. This deliberately
    /// preserves `dial_udp_transport` semantics for protocols with no
    /// speculative ownership to promote.
    pub fn ready(transport: Arc<T>) -> Self {
        Self::new(async move { Ok(transport) })
    }

    /// Consume the preparation, run its one-shot promotion, then expose the
    /// transport. A failed promotion is fail-closed: the transport is dropped
    /// and cannot be sent on by a caller.
    pub async fn commit(self) -> anyhow::Result<Arc<T>> {
        self.commit.await
    }
}
pub(super) async fn prepare_detached_quic_transport<T, P, F, Fut>(
    runtime: Arc<crate::runtime::NodeRuntime>,
    client: Arc<T>,
    prepare: F,
) -> anyhow::Result<PreparedUdpTransport<P>>
where
    T: crate::runtime::QuicRuntimeClient,
    P: ?Sized + PacketTransport + 'static,
    F: FnOnce(Arc<T>) -> Fut,
    Fut: Future<Output = anyhow::Result<Arc<P>>>,
{
    if !matches!(runtime.runtime, crate::runtime::ProtocolRuntime::Quic(_)) {
        anyhow::bail!("node '{}' has no QUIC runtime", runtime.node.name);
    }
    let task_scope = runtime.task_scope();
    let transport = {
        let operation = std::pin::pin!(prepare(Arc::clone(&client)));
        runtime.scope_tasks(operation).await?
    };
    Ok(PreparedUdpTransport::new(task_scope.scope_owned(
        async move {
            let crate::runtime::ProtocolRuntime::Quic(quic) = &runtime.runtime else {
                anyhow::bail!("node '{}' lost its QUIC runtime", runtime.node.name);
            };
            quic.publish_client(client).await?;
            Ok(transport)
        },
    )))
}

// TCP streams and UDP views share the generation client. Only target views
// own request observation. A speculative UDP exit publishes at commit.
macro_rules! quic_udp_outbound {
    ($vis:vis $handler:ident, $packet:ty, $client:ty, $name:literal) => {
        #[async_trait]
        impl TcpOutbound for $handler {
            async fn dial(
                &self, node: &Node, target: SocketAddr, domain: Option<&str>, timeout: Duration,
            ) -> anyhow::Result<ProxyStream> {
                let client = self.build_client(node, None).await?;
                self.dial_via_client(client, target, domain, timeout).await
            }

            async fn dial_runtime(
                &self, runtime: Arc<crate::runtime::NodeRuntime>, target: SocketAddr,
                domain: Option<&str>, timeout: Duration,
            ) -> anyhow::Result<ProxyStream> {
                let client = self.client_for_runtime(&runtime).await?;
                self.dial_via_client(client, target, domain, timeout).await
            }

            async fn dial_with_tcp(
                &self, _node: &Node, _target: SocketAddr, _domain: Option<&str>,
                _tcp: tokio::net::TcpStream, _timeout: Duration,
            ) -> anyhow::Result<ProxyStream> {
                anyhow::bail!(concat!($name, " runs over QUIC; a bare TCP connection cannot be reused"))
            }
        }

        impl $handler {
            async fn client_for_runtime(
                &self, runtime: &crate::runtime::NodeRuntime,
            ) -> anyhow::Result<Arc<$client>> {
                let slot = runtime.quic()?;
                runtime.quic_client(|| self.build_client(&runtime.node, Some((slot, false)))).await
            }

            // A winning prefix keeps TrackedState through its stream or datagram view,
            // without ever installing the private client in the generation slot.
            pub(super) async fn dial_detached_tcp(
                &self, runtime: Arc<crate::runtime::NodeRuntime>, target: SocketAddr,
                domain: Option<&str>, timeout: Duration,
            ) -> anyhow::Result<ProxyStream> {
                let client = self.build_client(&runtime.node, Some((runtime.quic()?, true))).await?;
                self.dial_via_client(client, target, domain, timeout).await
            }

            pub(super) async fn dial_detached_packet(
                &self, runtime: Arc<crate::runtime::NodeRuntime>, target: SocketAddr,
                domain: Option<&str>, timeout: Duration,
            ) -> anyhow::Result<Arc<dyn PacketTransport>> {
                let client = self.build_client(&runtime.node, Some((runtime.quic()?, true))).await?;
                Ok(self.udp_transport_via_client(client, target, domain, timeout, false).await?)
            }

            async fn detached_udp<P: ?Sized + PacketTransport + 'static>(
                &self, runtime: Arc<crate::runtime::NodeRuntime>, target: SocketAddr,
                domain: Option<&str>, timeout: Duration, observe: bool, project: fn(Arc<$packet>) -> Arc<P>,
            ) -> anyhow::Result<super::PreparedUdpTransport<P>> {
                let slot = runtime.quic()?;
                let client = self.build_client(&runtime.node, Some((slot, true))).await?;
                super::prepare_detached_quic_transport(runtime, client, |client| async move {
                    self.udp_transport_via_client(client, target, domain, timeout, observe).await.map(project)
                }).await
            }

            $vis async fn prepare_udp_source(
                &self, runtime: Arc<crate::runtime::NodeRuntime>, target: SocketAddr,
                domain: Option<&str>, timeout: Duration, speculative: bool,
            ) -> anyhow::Result<super::PreparedUdpTransport<dyn super::MultiTargetTransport>> {
                if speculative {
                    return self.detached_udp::<dyn super::MultiTargetTransport>(runtime, target, domain, timeout, false, |p| p).await;
                }
                let client = self.client_for_runtime(&runtime).await?;
                let source = self.udp_transport_via_client(client, target, domain, timeout, false).await?;
                Ok(super::PreparedUdpTransport::ready(source))
            }
        }

        #[async_trait]
        impl super::SharedSourceOutbound for $handler {
            async fn prepare_shared_source(
                &self, runtime: Arc<crate::runtime::NodeRuntime>, target: SocketAddr, domain: Option<&str>,
                timeout: Duration, speculative: bool, _: super::SharedSourceContext,
            ) -> anyhow::Result<super::PreparedUdpTransport<dyn super::MultiTargetTransport>> {
                self.prepare_udp_source(runtime, target, domain, timeout, speculative).await
            }
        }

        #[async_trait]
        impl PacketOutbound for $handler {
            async fn dial_udp_transport(&self, node: &Node, target: SocketAddr, domain: Option<&str>, timeout: Duration) -> anyhow::Result<Arc<dyn PacketTransport>> {
                let client = self.build_client(node, None).await?;
                Ok(self.udp_transport_via_client(client, target, domain, timeout, true).await?)
            }

            async fn dial_udp_transport_runtime(&self, runtime: Arc<crate::runtime::NodeRuntime>, target: SocketAddr, domain: Option<&str>, timeout: Duration) -> anyhow::Result<Arc<dyn PacketTransport>> {
                let client = self.client_for_runtime(&runtime).await?;
                Ok(self.udp_transport_via_client(client, target, domain, timeout, true).await?)
            }

            async fn dial_udp_transport_speculative_runtime(&self, runtime: Arc<crate::runtime::NodeRuntime>, target: SocketAddr, domain: Option<&str>, timeout: Duration) -> anyhow::Result<super::PreparedUdpTransport> {
                self.detached_udp::<dyn PacketTransport>(runtime, target, domain, timeout, true, |p| p).await
            }
        }
    };
}
pub(super) use quic_udp_outbound;

/// Adapter presenting a raw `UdpSocket` (e.g. the direct handler's
/// bypass-marked socket) as a [`PacketTransport`].
#[derive(Debug)]
pub struct UdpSocketTransport {
    socket: Arc<tokio::net::UdpSocket>,
    relay_addr: SocketAddr,
}

impl UdpSocketTransport {
    pub fn new(socket: Arc<tokio::net::UdpSocket>, relay_addr: SocketAddr) -> Self {
        Self { socket, relay_addr }
    }
}

impl AtomicDatagrams for UdpSocketTransport {
    fn poll_send_batch(
        &self,
        cx: &mut Context<'_>,
        target: SocketAddr,
        _: Option<&str>,
        payloads: &[&[u8]],
    ) -> Poll<Result<usize, BatchSendError>> {
        submit_prefix(payloads, |data| {
            self.socket
                .poll_send_to(cx, data, target)
                .map_ok(|_| ())
                .map_err(|e| {
                    crate::socket_error::PhysicalSocketError::annotate(target.ip(), e).into()
                })
        })
    }
}

pub(crate) fn submit_prefix<E: From<io::Error>>(
    payloads: &[&[u8]],
    mut submit: impl FnMut(&[u8]) -> Poll<Result<(), E>>,
) -> Poll<Result<usize, E>> {
    use std::task::Poll;
    let n = payloads.len().min(MAX_NATIVE_DATAGRAMS);
    if n == 0 {
        return Poll::Ready(Err(io::Error::from(io::ErrorKind::InvalidInput).into()));
    }
    for (i, data) in payloads[..n].iter().enumerate() {
        match submit(data) {
            Poll::Ready(Ok(())) => {}
            failed if i == 0 => return failed.map(|r| r.map(|()| 1)),
            _ => return Poll::Ready(Ok(i)),
        }
    }
    Poll::Ready(Ok(n))
}

impl PacketTransport for UdpSocketTransport {
    fn relay_addr(&self) -> SocketAddr {
        self.relay_addr
    }
    fn send_timeout_is_congestion(&self) -> bool {
        true
    }
    fn start_send<'a>(&'a self, send: PacketSend<'a>) -> SendUdpFuture<'a> {
        if send.current.is_some() {
            return SendUdpFuture::Rejected(super::PacketRejection::Policy);
        }
        SendUdpFuture::Atomic(self, self.relay_addr, None, send)
    }
    fn receive<'a>(
        &'a self,
        mut slots: crate::proxy::PacketSlots<'a>,
    ) -> crate::proxy::RecvUdpFuture<'a> {
        crate::proxy::RecvUdpFuture::new(async move {
            let buf = slots.first()?;
            let mut buf = tokio::io::ReadBuf::new(buf);
            let peer = std::future::poll_fn(|cx| self.socket.poll_recv_from(cx, &mut buf)).await?;
            let packet = (buf.filled().len(), peer);
            Ok(
                slots.tail(packet, |buf| match self.socket.try_recv_from(buf) {
                    Ok(next) => Ok(Some(next)),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
                    Err(e) => Err(e),
                }),
            )
        })
    }

    fn receive_backlog(&self) -> bool {
        super::datagram::backlog(&self.socket)
    }
}

#[cfg(all(test, target_os = "linux"))]
mod socket_mark_tests;
