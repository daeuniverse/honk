use async_trait::async_trait;
use std::fmt::Debug;
use std::net::SocketAddr;
use std::sync::Arc;

use super::AsyncReadWrite;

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
#[async_trait]
pub trait PacketTransport: Send + Sync + Debug {
    /// The relay target a flow reports as its destination.
    fn relay_addr(&self) -> SocketAddr;
    /// Whether server-carried metadata may authoritatively name a logical
    /// reply source before the endpoint has observed its first response.
    fn allows_full_cone_replies(&self) -> bool {
        false
    }
    /// Per-packet send deadline. QUIC transports derive this from SRTT;
    /// non-QUIC transports retain the five-second driver default.
    fn send_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(5)
    }
    /// Capture the ACK baseline before an asynchronous QUIC send begins.
    fn record_quic_send_started(&self) -> QuicSendToken {
        QuicSendToken::INACTIVE
    }
    /// Record a packet accepted by the QUIC transport; the path watchdog
    /// waits for its ACK before declaring a black hole.
    fn record_quic_send_success(&self, _token: QuicSendToken) {}
    /// Record a QUIC packet wait that reached its deadline.
    fn record_quic_send_timeout(&self, _token: QuicSendToken) {}
    /// Record a non-timeout send failure so a failed send cannot arm a path wait.
    fn record_quic_send_failure(&self, _token: QuicSendToken) {}
    /// A watchdog-confirmed stall, not a later close or an unrelated stream error.
    fn quic_stall_episode(&self) -> Option<u64> {
        None
    }
    /// Whether a driver send deadline is packet-local congestion rather than
    /// evidence that the tunnel died. Stream-framed transports keep the safe
    /// default of `false`; atomic datagram/QUIC waits opt in.
    fn send_timeout_is_congestion(&self) -> bool {
        false
    }
    async fn send_packet(&self, data: &[u8]) -> std::io::Result<()>;
    /// Stronger admission for a flow's first datagram. Queue-backed tunnels
    /// override this to complete only after their writer flushes the packet.
    async fn send_packet_confirmed(&self, data: &[u8]) -> std::io::Result<()> {
        self.send_packet(data).await
    }
    /// Admit the first datagram under its selecting route's authority.
    async fn send_packet_checked(
        &self,
        _data: &[u8],
        _current: &(dyn Fn() -> bool + Send + Sync),
    ) -> std::io::Result<()> {
        Err(super::PacketRejection::Policy.into())
    }
    async fn recv_packet(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)>;
    /// Receive into a nonempty slice of slots. Success fills an ordered prefix of
    /// `1..=slots.len()` slots; a datagram payload may be empty.
    async fn recv_packets(&self, slots: &mut [DatagramSlot]) -> std::io::Result<usize> {
        let slot = slots.first_mut().ok_or(std::io::ErrorKind::InvalidInput)?;
        let (len, peer) = self.recv_packet(&mut slot.wire).await?;
        slot.packet = Ok(Some((0..len, peer)));
        Ok(1)
    }

    /// A backlog hint, not proof that another complete datagram is ready.
    fn receive_backlog(&self) -> bool {
        false
    }
}

/// One caller-owned wire buffer. A batch preserves each datagram's decode result in arrival order.
#[derive(Debug)]
pub struct DatagramSlot {
    pub wire: Box<[u8]>,
    pub packet: std::io::Result<Option<(std::ops::Range<usize>, SocketAddr)>>,
}

impl DatagramSlot {
    pub fn new(bytes: usize) -> Self {
        Self {
            wire: vec![0; bytes].into_boxed_slice(),
            packet: Ok(None),
        }
    }
    pub fn take_packet(&mut self) -> std::io::Result<Option<(&[u8], SocketAddr)>> {
        let Some((range, peer)) = std::mem::replace(&mut self.packet, Ok(None))? else {
            return Ok(None);
        };
        let payload = self
            .wire
            .get(range)
            .ok_or(std::io::ErrorKind::InvalidData)?;
        Ok(Some((payload, peer)))
    }
}

/// Maximum number of datagrams submitted in one native I/O turn.
pub const MAX_NATIVE_DATAGRAMS: usize = 16;
/// Atomic same-view datagrams: one serialized sender and one receiver per association.
/// On success the nonempty prefix is committed; Pending and Err commit nothing.
pub trait NativeDatagrams: Send + Sync {
    fn poll_send(
        &self,
        cx: &mut std::task::Context<'_>,
        target: SocketAddr,
        domain: Option<&str>,
        payloads: &[&[u8]],
    ) -> std::task::Poll<std::io::Result<usize>>;
    /// True only when another datagram is already queued after a full receive batch.
    fn receive_backlog(&self) -> bool;
    fn poll_recv(
        &self,
        cx: &mut std::task::Context<'_>,
        slots: &mut [DatagramSlot],
    ) -> std::task::Poll<std::io::Result<usize>>;
}

impl dyn NativeDatagrams + '_ {
    pub async fn send_one(
        &self,
        target: SocketAddr,
        domain: Option<&str>,
        data: &[u8],
        admitted: Option<&std::sync::atomic::AtomicBool>,
        current: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> std::io::Result<()> {
        std::future::poll_fn(|cx| {
            if current.is_some_and(|current| !current()) {
                return std::task::Poll::Ready(Err(super::PacketRejection::Cancelled.into()));
            }
            let n = std::task::ready!(self.poll_send(cx, target, domain, &[data]))?;
            assert_eq!(n, 1, "native datagram send returned an invalid prefix");
            if let Some(admitted) = admitted {
                admitted.store(true, std::sync::atomic::Ordering::Release);
            }
            std::task::Poll::Ready(Ok(()))
        })
        .await
    }
}
/// One logical UDP association that can address any destination, the unit a
/// core source scope shares across a client's destinations. Replies must carry
/// the real peer from [`PacketTransport::recv_packet`], never a captured target.
///
/// Implementors give `send_packet` and `send_to` one unboxed inherent helper so
/// the ordinary path pays no second `async_trait` boxing.
#[async_trait]
pub trait MultiTargetTransport: PacketTransport {
    /// Optional atomic wire I/O; joined stream carriers retain their original send future.
    fn native_datagrams(&self) -> Option<&dyn NativeDatagrams> {
        None
    }
    /// `domain` is the name the flow was dialed by, when any. `confirmed`
    /// requests the first-datagram admission of [`PacketTransport::send_packet_confirmed`];
    /// `admitted` is set once the datagram reached the wire path.
    async fn send_to(
        &self,
        target: SocketAddr,
        domain: Option<&str>,
        data: &[u8],
        confirmed: bool,
        admitted: Option<&std::sync::atomic::AtomicBool>,
    ) -> std::io::Result<()>;
    /// Admit the first datagram of a routed view on this shared source.
    async fn send_to_checked(
        &self,
        _target: SocketAddr,
        _domain: Option<&str>,
        _data: &[u8],
        _admitted: Option<&std::sync::atomic::AtomicBool>,
        _current: &(dyn Fn() -> bool + Send + Sync),
    ) -> std::io::Result<()> {
        Err(super::PacketRejection::Policy.into())
    }
    /// Server address reported when a shared association is reused.
    fn carrier_addr(&self) -> Option<SocketAddr> {
        None
    }
    /// Whether a cancelled frame write has torn this transport's reliable
    /// stream, so every later send fails with [`super::FrameInterrupted`].
    fn frame_stream_torn(&self) -> bool {
        false
    }
}

/// A single send owns `admitted`. After the backend takes custody, poll the
/// same future through its acknowledgement even if the selection changes.
pub(crate) async fn send_with_admission_check(
    send: impl Future<Output = std::io::Result<()>>,
    admitted: &std::sync::atomic::AtomicBool,
    current: &(dyn Fn() -> bool + Send + Sync),
) -> std::io::Result<()> {
    let mut send = std::pin::pin!(send);
    std::future::poll_fn(|cx| {
        if !admitted.load(std::sync::atomic::Ordering::Acquire) && !current() {
            return std::task::Poll::Ready(Err(super::PacketRejection::Cancelled.into()));
        }
        send.as_mut().poll(cx)
    })
    .await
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
pub(crate) struct FramePoison(std::sync::atomic::AtomicBool);

impl FramePoison {
    /// Fails fast on a torn stream without marking a new write in flight.
    pub(crate) fn check(&self) -> std::io::Result<()> {
        if self.is_set() {
            return Err(super::FrameInterrupted.into());
        }
        Ok(())
    }

    /// Marks a frame write in flight. From here the write can leave a partial
    /// frame, so the datagram is `admitted`: a later deadline tears the stream
    /// rather than staying packet-local congestion.
    pub(crate) fn begin(
        &self,
        admitted: Option<&std::sync::atomic::AtomicBool>,
    ) -> std::io::Result<FrameWrite<'_>> {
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
    pub(crate) async fn write_checked<W: tokio::io::AsyncWrite + Unpin>(
        &self,
        writer: &mut W,
        frame: &[u8],
        admitted: Option<&std::sync::atomic::AtomicBool>,
        tls_handoff: bool,
        current: &(dyn Fn() -> bool + Send + Sync),
    ) -> std::io::Result<()> {
        use std::io::{Error, ErrorKind};
        use tokio::io::AsyncWriteExt;

        self.check()?;
        let accepted = if tls_handoff {
            if !current() {
                return Err(super::PacketRejection::Cancelled.into());
            }
            0
        } else {
            let n = std::future::poll_fn(|cx| {
                if !current() {
                    return std::task::Poll::Ready(Err(super::PacketRejection::Cancelled.into()));
                }
                std::pin::Pin::new(&mut *writer).poll_write(cx, frame)
            })
            .await?;
            if n == 0 {
                return Err(Error::from(ErrorKind::WriteZero));
            }
            n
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
pub(crate) struct FrameWrite<'a>(&'a std::sync::atomic::AtomicBool);

impl FrameWrite<'_> {
    pub(crate) fn complete(self) {
        self.0.store(false, std::sync::atomic::Ordering::Release);
    }
}

pub(crate) trait MuxSession: crate::session::ManagedSession + Sized + 'static {
    type Stream: AsyncReadWrite + 'static;
    type Packet: PacketTransport + 'static;
    #[cfg(any(feature = "rprx", test))]
    fn check_ready(
        self: Arc<Self>,
    ) -> impl Future<Output = Result<(), crate::session::OpenError>> + Send {
        std::future::ready(match self.state() {
            crate::session::SessionState::Active => Ok(()),
            crate::session::SessionState::Draining => Err(crate::session::OpenError::Draining(
                anyhow::anyhow!("mux carrier is draining"),
            )),
            crate::session::SessionState::Closed => Err(crate::session::OpenError::Session(
                anyhow::anyhow!("mux carrier is closed"),
            )),
        })
    }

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

#[async_trait]
impl<T: Send + Sync> PacketTransport for RuntimeOwnedPacketTransport<T> {
    fn relay_addr(&self) -> SocketAddr {
        self.inner.relay_addr()
    }
    fn allows_full_cone_replies(&self) -> bool {
        self.inner.allows_full_cone_replies()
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

    async fn send_packet(&self, data: &[u8]) -> std::io::Result<()> {
        self.inner.send_packet(data).await
    }

    async fn send_packet_confirmed(&self, data: &[u8]) -> std::io::Result<()> {
        self.inner.send_packet_confirmed(data).await
    }

    async fn send_packet_checked(
        &self,
        data: &[u8],
        current: &(dyn Fn() -> bool + Send + Sync),
    ) -> std::io::Result<()> {
        self.inner.send_packet_checked(data, current).await
    }

    async fn recv_packet(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        self.inner.recv_packet(buf).await
    }

    async fn recv_packets(&self, slots: &mut [DatagramSlot]) -> std::io::Result<usize> {
        self.inner.recv_packets(slots).await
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
    commit: std::pin::Pin<Box<dyn Future<Output = anyhow::Result<Arc<T>>> + Send>>,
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

#[async_trait]
impl PacketTransport for UdpSocketTransport {
    fn relay_addr(&self) -> SocketAddr {
        self.relay_addr
    }
    fn send_timeout_is_congestion(&self) -> bool {
        true
    }
    async fn send_packet(&self, data: &[u8]) -> std::io::Result<()> {
        self.socket.send_to(data, self.relay_addr).await?;
        Ok(())
    }
    async fn recv_packet(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        self.socket.recv_from(buf).await
    }
}

#[cfg(all(test, target_os = "linux"))]
mod socket_mark_tests;
