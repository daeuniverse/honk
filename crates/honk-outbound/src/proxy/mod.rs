//! Fixed-slot dispatch for built-in protocols and explicitly registered custom handlers.

pub use crate::quic::bridge::{BindingClock, LocalBudget, LocalDatagramPort, notify_local};
pub(crate) mod addr;
pub mod anytls;
pub mod block;
mod chain;
mod datagram;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod native_udp;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use native_udp::NativeUdpSource;
pub mod direct;
pub mod hysteria2;
pub mod juicity;
pub mod shadowsocks;
pub mod socks5;
#[cfg(any(target_os = "linux", target_os = "android", feature = "rprx"))]
mod steady;
#[cfg(any(target_os = "linux", target_os = "android", feature = "rprx"))]
pub use steady::{PressureMailbox, SteadyTcp};
pub(crate) mod transport;
pub mod trojan;
pub mod tuic;
pub(crate) mod uot;
#[cfg(feature = "rprx")]
pub mod vless;
#[cfg(feature = "rprx")]
pub mod vmess;
pub mod wireguard;

mod error;
mod outbound;
mod packet;
mod registered;
mod registry;

pub(crate) use chain::PacketPrefix;
pub use direct::{DirectMark, SocketPurpose};
pub(crate) use error::HopIoFailure;
#[cfg(test)]
pub(crate) use error::io_node_failure;
pub use error::{
    ChainHopFailure, DialFailureScope, FrameInterrupted, MissingProtocolHandler, NodeFailure,
    PacketErrorClass, PacketRejection, TargetFailure, TunnelUnsupported, dial_failure_scope,
    failed_hop, is_frame_interrupted, is_packet_rejection, is_source_drained, node_failure,
    packet_error_class, packet_rejection, source_drained, target_failure, tunnel_unsupported,
};
pub(crate) use error::{
    QuicCarrierFault, find_cause, io_packet_rejection, io_target_failure, is_target_failure,
    next_cause, node_failure_cause, node_failure_episode, nonphysical_hop, quic_carrier_error,
    quic_carrier_io_error, retain_typed_io_error, send_size_refusal, shared_failure_cause,
};
pub use outbound::{
    PacketOutbound, ProbeableOutbound, SharedSourceContext, SharedSourceKey, SharedSourceOutbound,
    TcpOutbound, TunnelDialOptions, WarmOutcome, WarmRequirement, WarmableOutbound,
};
pub use packet::{
    AtomicDatagrams, BatchSendError, DatagramSlot, MAX_NATIVE_DATAGRAMS, MultiTargetTransport,
    PacketAuthority, PacketOperation, PacketSend, PacketSlots, PacketTransport,
    PreparedUdpTransport, QuicSendAttempt, QuicSendToken, RecvUdpFuture, SendUdpFuture,
    SourceSendReadiness, UdpSocketTransport, packet_transport_with_owner,
};
pub(crate) use packet::{FramePoison, MuxSession, submit_prefix, while_current};
pub use registered::{ProtocolEntry, RegisteredProtocol};
pub use registry::{DialRef, ProxyRegistry};

#[cfg(test)]
pub(crate) fn test_prefix_refusal(next: usize) -> anyhow::Error {
    error::IntermediateTargetFailure::dial(
        next,
        TargetFailure(anyhow::anyhow!("next hop refused")).into(),
    )
}

#[cfg(test)]
use anytls::AnyTlsHandler;
#[cfg(test)]
use async_trait::async_trait;
#[cfg(test)]
use direct::DirectHandler;
#[cfg(test)]
use honk_config::node::Node;
#[cfg(test)]
use honk_config::types::NodeProtocol;
use std::fmt::Debug;
use std::net::SocketAddr;
#[cfg(test)]
use std::sync::Arc;
#[cfg(test)]
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite};

/// Trait object-compatible combination of async I/O traits used for proxy streams.
///
/// This allows a `ProxyStream` to hold either a plain `TcpStream` or a
/// TLS-wrapped stream (e.g. `tokio_boring::SslStream<TcpStream>`)
/// without exposing the concrete type to downstream relay code.
///
/// The `as_any`/`into_any` accessors let the relay layer downcast back to a
/// concrete `TcpStream` so direct (unwrapped) connections can use the
/// zero-copy `splice(2)` datapath.
pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Send + Unpin + Debug {
    /// Borrow this stream as `Any` for type checks.
    fn as_any(&self) -> &dyn std::any::Any;
    fn as_any_mut(&mut self) -> Option<&mut dyn std::any::Any> {
        None
    }
    /// Consume this boxed stream as `Any` for owned downcasts.
    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any>;
}

impl<T> AsyncReadWrite for T
where
    T: AsyncRead + AsyncWrite + Send + Unpin + Debug + 'static,
{
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn std::any::Any> {
        Some(self)
    }

    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }
}

/// A duplex stream that can lend its next readable bytes without a caller buffer.
pub trait BufferedDuplex: AsyncBufRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncBufRead + AsyncWrite + Send + Unpin> BufferedDuplex for T {}

/// Keeps an owner alive until after the inner I/O is dropped.
///
/// Independently retained I/O handles or driver tasks must retain their own owner.
pub struct RuntimeOwnedIo<S, T> {
    inner: S,
    _owner: T,
}

impl<S, T> RuntimeOwnedIo<S, T> {
    pub fn new(inner: S, owner: T) -> Self {
        Self {
            inner,
            _owner: owner,
        }
    }
}

impl<S, T> std::fmt::Debug for RuntimeOwnedIo<S, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuntimeOwnedIo").finish_non_exhaustive()
    }
}

impl<S: AsyncRead + Unpin, T: Unpin> AsyncRead for RuntimeOwnedIo<S, T> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncBufRead + Unpin, T: Unpin> AsyncBufRead for RuntimeOwnedIo<S, T> {
    fn poll_fill_buf(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<&[u8]>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_fill_buf(cx)
    }

    fn consume(self: std::pin::Pin<&mut Self>, amt: usize) {
        std::pin::Pin::new(&mut self.get_mut().inner).consume(amt);
    }
}

impl<S: AsyncWrite + Unpin, T: Unpin> AsyncWrite for RuntimeOwnedIo<S, T> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub struct ProxyStream {
    /// Boxed so it can hold either a plain TCP or TLS-wrapped stream.
    stream: Box<dyn AsyncReadWrite>,
    // Fields drop in declaration order: release the I/O before its admission owner.
    _owner: Option<Box<dyn Send + Unpin>>,
    pub target_addr: SocketAddr,
    /// Domain-based routing support.
    pub target_domain: Option<String>,
}

impl std::fmt::Debug for ProxyStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyStream")
            .field("stream", &self.stream)
            .field("target_addr", &self.target_addr)
            .field("target_domain", &self.target_domain)
            .finish_non_exhaustive()
    }
}

impl ProxyStream {
    #[cfg(not(feature = "rprx"))]
    fn is_vision_splice_stream(_: &dyn std::any::Any) -> bool {
        false
    }

    pub fn new(
        stream: Box<dyn AsyncReadWrite>,
        target_addr: SocketAddr,
        target_domain: Option<&str>,
    ) -> Self {
        Self {
            stream,
            _owner: None,
            target_addr,
            target_domain: target_domain.map(str::to_owned),
        }
    }

    pub fn io_mut(&mut self) -> &mut dyn AsyncReadWrite {
        self.stream.as_mut()
    }

    pub fn is_unowned_tcp(&self) -> bool {
        self._owner.is_none() && (*self.stream).as_any().is::<tokio::net::TcpStream>()
    }

    pub fn into_parts(self) -> (Box<dyn AsyncReadWrite>, impl Send + Unpin) {
        (self.stream, self._owner)
    }

    pub fn into_boxed_io(self) -> Box<dyn AsyncReadWrite> {
        match self._owner {
            Some(owner) => Box::new(RuntimeOwnedIo::new(self.stream, owner)),
            None => self.stream,
        }
    }

    /// If the dialled stream is a plain `TcpStream` (direct/bypass
    /// connections), return it as an owned socket so the relay can use the
    /// zero-copy `splice(2)` path. Returns `self` unchanged for wrapped
    /// (TLS/protocol) streams.
    pub fn into_tcp_stream(self) -> Result<tokio::net::TcpStream, Self> {
        // NOTE: `(*stream).as_any()` dispatches through the trait
        // object's vtable. `self.stream.as_any()` would instead resolve to
        // the blanket `impl<T> AsyncReadWrite for T` with T = `Box<dyn
        // AsyncReadWrite>` (tokio implements AsyncRead/AsyncWrite for
        // Box<T>, so the Box itself satisfies the blanket bound), and the
        // returned `Any` would wrap the Box — every downcast would fail.
        if !self.is_unowned_tcp() {
            return Err(self);
        }
        let Self { stream, .. } = self;
        match stream.into_any().downcast::<tokio::net::TcpStream>() {
            Ok(stream) => Ok(*stream),
            // The type was checked immediately above.
            Err(_) => unreachable!("AsyncReadWrite type changed between checks"),
        }
    }

    /// Borrow the physical socket for a pool probe without transferring its owner.
    /// Opaque carriers cannot be probed at the fd level.
    pub fn borrowed_fd(&self) -> Option<std::os::fd::BorrowedFd<'_>> {
        use crate::tls::{BatchRead, TlsStream};
        use std::os::fd::{AsFd, BorrowedFd};
        use tokio_boring::SslStream;

        fn tls<T: 'static>(io: &dyn std::any::Any) -> Option<&T> {
            io.downcast_ref::<T>()
                .or_else(|| io.downcast_ref::<BatchRead<T>>().map(BatchRead::get_ref))
        }

        fn project<T: AsFd + 'static>(io: &dyn std::any::Any) -> Option<BorrowedFd<'_>> {
            if let Some(tcp) = io.downcast_ref::<T>() {
                return Some(tcp.as_fd());
            }
            tls::<TlsStream<T>>(io)
                .map(TlsStream::get_ref)
                .or_else(|| {
                    tls::<SslStream<crate::tls::RecordReader<T>>>(io).map(SslStream::get_ref)
                })
                .map(|s| s.get_ref().as_fd())
                .or_else(|| tls::<SslStream<T>>(io).map(|s| s.get_ref().as_fd()))
        }

        let io = (*self.stream).as_any();
        project::<tokio::net::TcpStream>(io)
            .or_else(|| project::<crate::transport_quality::tcp::ObservedTcp>(io))
    }

    /// Only known physical TLS readers can reuse spare memory from another
    /// packet flow. Never expose it to an opaque transport or custom handler.
    pub fn reads_tls_records(&self) -> bool {
        type Tls = crate::tls::BatchRead<
            crate::tls::TlsStream<crate::transport_quality::tcp::ObservedTcp>,
        >;
        let stream = (*self.stream).as_any();
        #[cfg(feature = "rprx")]
        if Self::is_plain_vless_tls(stream) {
            return true;
        }
        stream.is::<Tls>()
    }

    /// Projects a known buffered codec without unwrapping opaque carriers or losing their owners.
    pub fn buffered_duplex_mut(&mut self) -> Option<&mut dyn BufferedDuplex> {
        shadowsocks::buffered_duplex(&mut *self.stream)
    }

    pub(crate) fn with_owner<T>(mut self, owner: T) -> Self
    where
        T: Send + Unpin + 'static,
    {
        self._owner = Some(match self._owner.take() {
            Some(previous) => Box::new((previous, owner)),
            None => Box::new(owner),
        });
        self
    }
}

#[cfg(test)]
mod request_observation_support;
#[cfg(test)]
mod tests;

#[cfg(test)]
mod runtime_owned_io_tests {
    use super::RuntimeOwnedIo;
    use std::io::Read;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::{OwnedSemaphorePermit, Semaphore};

    struct SocketOwner {
        peer: std::os::unix::net::UnixStream,
        _permit: OwnedSemaphorePermit,
    }

    impl Drop for SocketOwner {
        fn drop(&mut self) {
            assert_eq!(
                self.peer.read(&mut [0]).unwrap(),
                0,
                "stream socket must close before its credit is released"
            );
        }
    }

    #[tokio::test]
    async fn buffered_read_forwards_the_slice_and_keeps_its_owner() {
        use tokio::io::AsyncBufReadExt;

        let data = b"buffered reply".as_slice();
        let capacity = Arc::new(Semaphore::new(1));
        let permit = capacity.clone().acquire_owned().await.unwrap();
        let mut io = RuntimeOwnedIo::new(data, permit);
        assert_eq!(io.fill_buf().await.unwrap().as_ptr(), data.as_ptr());
        io.consume(3);
        assert_eq!(io.fill_buf().await.unwrap(), &data[3..]);
        assert_eq!(capacity.available_permits(), 0);
        drop(io);
        assert_eq!(capacity.available_permits(), 1);
    }

    #[tokio::test]
    async fn split_stream_retains_owner_until_socket_teardown() {
        let (stream, peer) = std::os::unix::net::UnixStream::pair().unwrap();
        stream.set_nonblocking(true).unwrap();
        peer.set_nonblocking(true).unwrap();
        let capacity = Arc::new(Semaphore::new(1));
        let owner = SocketOwner {
            peer: peer.try_clone().unwrap(),
            _permit: capacity.clone().acquire_owned().await.unwrap(),
        };
        let stream = RuntimeOwnedIo::new(tokio::net::UnixStream::from_std(stream).unwrap(), owner);
        let (mut reader, writer) = tokio::io::split(stream);
        let mut peer = tokio::net::UnixStream::from_std(peer).unwrap();
        drop(writer);
        assert_eq!(capacity.available_permits(), 0);
        peer.write_all(b"reply").await.unwrap();
        let mut reply = [0; 5];
        reader.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"reply");
        assert_eq!(capacity.available_permits(), 0);
        drop(reader);
        assert_eq!(capacity.available_permits(), 1);
    }
}
