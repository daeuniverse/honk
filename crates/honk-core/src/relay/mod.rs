//! TCP relay engine.
//!
//! Handles bidirectional data relay between a client connection and a
//! proxy connection. Wrapped streams (TLS/protocol) use async I/O with
//! a pair of frame-sized async copy loops; when both ends are plain `TcpStream`s
//! (direct connections), the `splice` module relays them zero-copy via
//! `splice(2)` with automatic fallback to the copy path. An unencrypted Vision
//! carrier starts in the copy loops and may lend its socket to the same
//! splice engine once both directions are Direct (`vision`).
//!
//! ## Architecture
//!
//! ```text
//! Client ◄═══════► honk-core ◄═══════► Proxy Server ◄═══════► Target
//!          (TCP)              (SOCKS5)                  (TCP)
//! ```

mod drain;
pub mod splice;
#[cfg(feature = "rprx")]
mod vision;

#[cfg(test)]
mod progress_tests;
#[cfg(all(test, target_os = "linux"))]
pub(crate) mod remote_memory_tests;

use self::drain::{CopyProgress, drain_idle};
use futures::FutureExt;
use parking_lot::Mutex;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
#[cfg(packet_datapath)]
use tokio::io::ReadBuf;
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::debug;

/// Relay a transparent client connection through a dialed proxy stream.
///
/// A direct dial yields a plain `TcpStream` and relays through `splice(2)`;
/// an unencrypted Vision carrier copies until both directions are Direct and
/// may then splice its socket. Every other wrapped stream uses the copy relay.
/// All paths update the connection's live byte counters as data flows.
pub async fn relay_proxy(
    client: &mut TcpStream,
    proxy: honk_outbound::ProxyStream,
    client_addr: SocketAddr,
    target_addr: SocketAddr,
    progress: RelayProgress,
) -> anyhow::Result<RelayStats> {
    let proxy = match proxy.into_tcp_stream() {
        Ok(upstream) => {
            return splice::relay_splice(
                client,
                upstream,
                client_addr,
                target_addr,
                Some(progress),
            )
            .await;
        }
        Err(proxy) => proxy,
    };
    #[cfg(feature = "rprx")]
    let proxy = match proxy.into_vision_splice() {
        Ok(vision) => {
            return vision::relay_vision(client, vision, client_addr, target_addr, progress).await;
        }
        Err(proxy) => proxy,
    };
    relay_plain_proxy(client, proxy, client_addr, target_addr, progress).await
}

/// Check whether a connection error is ignorable (normal connection closure).
///
/// These errors occur during normal network operation and should not be
/// logged at warn level:
/// - `ConnectionReset` — peer sent RST
/// - `BrokenPipe` — writing to a closed connection
/// - `UnexpectedEof` — connection closed cleanly
/// - `TimedOut` — network timeout
/// - `NotConnected` — socket not connected
///
/// Go ref: `daerrors.IsIgnorableConnectionError`
pub fn is_ignorable_connection_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::NotConnected
    )
}

#[derive(Debug, thiserror::Error)]
#[error("client-side relay connection closed")]
pub(crate) struct ClientIoError;

#[derive(Debug)]
pub(crate) struct RelayError {
    error: std::io::Error,
    client: bool,
}

impl RelayError {
    pub(crate) fn new(error: std::io::Error, client_side: bool) -> Self {
        let client = client_side
            && matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::NotConnected
                    | std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::TimedOut
                    | std::io::ErrorKind::HostUnreachable
                    | std::io::ErrorKind::NetworkUnreachable
            );
        Self { error, client }
    }

    pub(crate) fn into_anyhow(self) -> anyhow::Error {
        let error = anyhow::Error::new(self.error);
        if self.client {
            error.context(ClientIoError)
        } else {
            error
        }
    }
}

/// Statistics for a relayed connection.
#[derive(Debug, Clone, Default)]
pub struct RelayStats {
    /// Bytes sent from client to proxy
    pub client_to_proxy: u64,
    /// Bytes sent from proxy to client
    pub proxy_to_client: u64,
    /// Total bytes transferred
    pub total_bytes: u64,
    /// Duration in milliseconds
    pub duration_ms: u64,
}

/// Live relay counters, source-arrival notification and accepted-write observation.
#[derive(Clone)]
pub struct RelayProgress {
    pub upload: std::sync::Arc<std::sync::atomic::AtomicU64>,
    pub download: std::sync::Arc<std::sync::atomic::AtomicU64>,
    pub outbound: Option<std::sync::Arc<crate::stats::OutboundTracker>>,
    /// First nonempty upstream read, independent of client write backpressure.
    pub first_response: Option<std::sync::Arc<dyn Fn() + Send + Sync>>,
    /// Accepted destination writes as `(upload_bytes, download_bytes)`.
    pub on_transfer: Option<std::sync::Arc<dyn Fn(u64, u64) + Send + Sync>>,
}

pub type OptionalRelayProgress = Option<RelayProgress>;

/// Preserve read-based live accounting while observing accepted writes.
pub(crate) struct RelayIo<S> {
    inner: S,
    counter: std::sync::Arc<std::sync::atomic::AtomicU64>,
    aggregate: Option<std::sync::Arc<crate::stats::OutboundTracker>>,
    on_progress: Option<std::sync::Arc<dyn Fn() + Send + Sync>>,
    on_transfer: Option<std::sync::Arc<dyn Fn(u64, u64) + Send + Sync>>,
    write_is_upload: bool,
}

impl<S> RelayIo<S> {
    pub(crate) fn wrap(
        inner: S,
        counter: std::sync::Arc<std::sync::atomic::AtomicU64>,
        aggregate: Option<std::sync::Arc<crate::stats::OutboundTracker>>,
        on_progress: Option<std::sync::Arc<dyn Fn() + Send + Sync>>,
        on_transfer: Option<std::sync::Arc<dyn Fn(u64, u64) + Send + Sync>>,
        write_is_upload: bool,
    ) -> Self {
        Self {
            inner,
            counter,
            aggregate,
            on_progress,
            on_transfer,
            write_is_upload,
        }
    }

    fn transferred(&self, n: usize) {
        if n > 0
            && let Some(callback) = &self.on_transfer
        {
            if self.write_is_upload {
                callback(n as u64, 0);
            } else {
                callback(0, n as u64);
            }
        }
    }
}

/// Pairs the relay ends so client reads count as upload and proxy reads as
/// download; only the proxy side reports the first upstream byte.
fn relay_io_pair<S1, S2>(
    client: S1,
    proxy: S2,
    progress: &RelayProgress,
) -> (RelayIo<S1>, RelayIo<S2>) {
    (
        RelayIo::wrap(
            client,
            progress.upload.clone(),
            progress.outbound.clone(),
            None,
            progress.on_transfer.clone(),
            false,
        ),
        RelayIo::wrap(
            proxy,
            progress.download.clone(),
            progress.outbound.clone(),
            progress.first_response.clone(),
            progress.on_transfer.clone(),
            true,
        ),
    )
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for RelayIo<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let poll = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &poll {
            let n = buf.filled().len() - before;
            if n > 0 {
                self.counter
                    .fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
                if let Some(aggregate) = &self.aggregate {
                    let bytes = if self.write_is_upload {
                        &aggregate.rx_bytes
                    } else {
                        &aggregate.tx_bytes
                    };
                    bytes.fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed);
                }
                if let Some(callback) = self.on_progress.take() {
                    callback();
                }
            }
        }
        poll
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for RelayIo<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let n = std::task::ready!(std::pin::Pin::new(&mut self.inner).poll_write(cx, data))?;
        self.transferred(n);
        std::task::Poll::Ready(Ok(n))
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
    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let n =
            std::task::ready!(std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, bufs))?;
        self.transferred(n);
        std::task::Poll::Ready(Ok(n))
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// Grace window after the first source EOF, counted as idle time. See
/// [`splice::DRAIN_DEADLINE`] for why the drain must be bounded.
const DRAIN_DEADLINE: std::time::Duration = splice::DRAIN_DEADLINE;

// A saturated read fits one AnyTLS frame without a one-byte tail.
const RELAY_BUF_SIZE: usize = u16::MAX as usize;
// Idle and chatty flows keep this small buffer; one saturated read marks a
// bulk flow, which uses the full frame size until an idle check window passes.
const RELAY_BUF_MIN: usize = 8 * 1024;
pub(crate) const COPY_BUFFER_MEMORY: usize = 2 * (RELAY_BUF_SIZE + RELAY_BUF_MIN);
// Both directions are polled by one task. Only one can hold an old and new buffer
// during replacement, leaving the other small-buffer allowance for both boxed timers.
const _: () = assert!(2 * size_of::<tokio::time::Sleep>() <= RELAY_BUF_MIN);

// Idle check window before shrinking back to RELAY_BUF_MIN (60-120 s without
// reads, avoiding churn across 30 s keepalives).
const RELAY_BUF_IDLE_SHRINK: std::time::Duration = std::time::Duration::from_secs(60);

struct IdleShrink {
    sleep: std::pin::Pin<Box<tokio::time::Sleep>>,
    armed_read: u64,
}

fn poll_idle_shrink(
    idle_shrink: &mut Option<IdleShrink>,
    buffer: &mut Vec<u8>,
    read_total: u64,
    cx: &mut std::task::Context<'_>,
) {
    use std::future::Future;

    if buffer.len() <= RELAY_BUF_MIN {
        return;
    }
    let shrink = idle_shrink.get_or_insert_with(|| IdleShrink {
        sleep: Box::pin(tokio::time::sleep(RELAY_BUF_IDLE_SHRINK)),
        armed_read: read_total,
    });
    let mut should_shrink = false;
    // Re-poll after reset so the task waker is registered for the new deadline.
    while shrink.sleep.as_mut().poll(cx).is_ready() {
        if read_total == shrink.armed_read {
            should_shrink = true;
            break;
        }
        shrink.armed_read = read_total;
        shrink
            .sleep
            .as_mut()
            .reset(tokio::time::Instant::now() + RELAY_BUF_IDLE_SHRINK);
    }
    if should_shrink {
        *idle_shrink = None;
        *buffer = vec![0; RELAY_BUF_MIN];
    }
}

/// Stops both copy directions where neither holds unwritten bytes, so the
/// relay can hand the connection to another engine without cancelling a
/// write.
///
/// A direction parks only at its read boundary and only while the other is
/// suspended in a read, which drops nothing. Both copy futures run in one
/// task, so the flags change only between their polls.
struct Park<'a> {
    /// The owner's own condition for handing over, on top of the read boundary.
    gate: &'a (dyn Fn() -> bool + Sync),
    waiting: [AtomicBool; 2],
    taken: AtomicBool,
}

impl Park<'_> {
    fn side(upload: bool) -> usize {
        usize::from(!upload)
    }

    /// Claims the park for the direction at its read boundary.
    fn take(&self, upload: bool) -> bool {
        let claim = !self.taken()
            && self.waiting[Self::side(!upload)].load(Ordering::Relaxed)
            && (self.gate)();
        if claim {
            self.taken.store(true, Ordering::Relaxed);
        }
        claim
    }

    fn set_waiting(&self, upload: bool, waiting: bool) {
        self.waiting[Self::side(upload)].store(waiting, Ordering::Relaxed);
    }

    fn taken(&self) -> bool {
        self.taken.load(Ordering::Relaxed)
    }
}

/// Copy one direction until EOF, then half-close the destination's write
/// side. The drain starts at source EOF, before a buffered final flush or
/// shutdown can block. A taken `park` returns without closing either side.
async fn copy_way<R, W>(
    rd: &mut R,
    wr: &mut W,
    progress: &CopyProgress,
    eof: &tokio::sync::Notify,
    upload: bool,
    park: Option<&Park<'_>>,
    (mut on_read, mut on_write): (impl FnMut(), impl FnMut(u64)),
) -> Result<(), RelayError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let read_error = |error| RelayError::new(error, upload);
    let write_error = |error| RelayError::new(error, !upload);
    // Sniffing or protocol setup may already have buffered bytes before the
    // relay starts, independently of bytes read by this copy loop.
    wr.flush().await.map_err(write_error)?;
    {
        let mut buffer = vec![0; RELAY_BUF_MIN];
        #[cfg(test)]
        if !upload {
            progress_tests::DOWNLINK_COPY_ALLOCS
                .set(progress_tests::DOWNLINK_COPY_ALLOCS.get() + 1);
        }
        let mut idle_shrink: Option<IdleShrink> = None;
        let mut n = 0;
        loop {
            if park.is_some_and(|park| park.take(upload)) {
                return Ok(());
            }
            let read = std::future::poll_fn(|cx| {
                use std::pin::Pin;
                use std::task::{Poll, ready};

                let mut chunk = tokio::io::ReadBuf::new(&mut buffer);
                match Pin::new(&mut *rd).poll_read(cx, &mut chunk) {
                    Poll::Ready(result) => {
                        if let Some(park) = park {
                            park.set_waiting(upload, false);
                        }
                        Poll::Ready(result.map(|()| chunk.filled().len()).map_err(read_error))
                    }
                    Poll::Pending => {
                        // copy_buf waits here without flushing buffered protocol writes.
                        let flushed = Pin::new(&mut *wr).poll_flush(cx);
                        if let Some(park) = park {
                            park.set_waiting(upload, matches!(flushed, Poll::Ready(Ok(()))));
                        }
                        ready!(flushed).map_err(write_error)?;
                        poll_idle_shrink(&mut idle_shrink, &mut buffer, n, cx);
                        Poll::Pending
                    }
                }
            })
            .await?;
            if read == 0 {
                eof.notify_one();
                break;
            }
            on_read();
            progress.read.store(n + read as u64, Ordering::Relaxed);
            let mut rest = &buffer[..read];
            while !rest.is_empty() {
                let written = wr.write(rest).await.map_err(write_error)?;
                if written == 0 {
                    return Err(write_error(std::io::ErrorKind::WriteZero.into()));
                }
                rest = &rest[written..];
                n += written as u64;
                on_write(written as u64);
                progress.written.store(n, Ordering::Relaxed);
            }
            if read == buffer.len() && read < RELAY_BUF_SIZE {
                buffer = vec![0; RELAY_BUF_SIZE];
                #[cfg(test)]
                if !upload {
                    progress_tests::DOWNLINK_COPY_ALLOCS
                        .set(progress_tests::DOWNLINK_COPY_ALLOCS.get() + 1);
                }
            }
        }
    }
    wr.flush().await.map_err(write_error)?;
    wr.shutdown().await.map_err(write_error)
}

/// Copies directly from the source's retained slice and advances it only for
/// bytes accepted by the writer.
#[cfg(packet_datapath)]
async fn copy_buf_way<R, W>(
    rd: &mut R,
    wr: &mut W,
    progress: &CopyProgress,
    eof: &tokio::sync::Notify,
    mut on_upload: impl FnMut(u64),
) -> Result<(), RelayError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let read_error = |error| RelayError::new(error, true);
    let write_error = |error| RelayError::new(error, false);
    wr.flush().await.map_err(write_error)?;

    let mut written_total = 0;
    let mut seen_read = 0;
    loop {
        let written = std::future::poll_fn(|cx| {
            let buf = match Pin::new(&mut *rd).poll_fill_buf(cx) {
                Poll::Pending => {
                    ready!(Pin::new(&mut *wr).poll_flush(cx)).map_err(write_error)?;
                    return Poll::Pending;
                }
                Poll::Ready(result) => result.map_err(read_error)?,
            };
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }

            // A pending or short write can leave this same slice at the front.
            let observed = written_total + buf.len() as u64;
            if observed > seen_read {
                seen_read = observed;
                progress.read.store(observed, Ordering::Relaxed);
            }
            let n = ready!(Pin::new(&mut *wr).poll_write(cx, buf)).map_err(write_error)?;
            if n == 0 {
                return Poll::Ready(Err(write_error(io::ErrorKind::WriteZero.into())));
            }
            Pin::new(&mut *rd).consume(n);
            Poll::Ready(Ok(n))
        })
        .await?;
        if written == 0 {
            eof.notify_one();
            break;
        }
        let written = written as u64;
        written_total += written;
        on_upload(written);
        progress.written.store(written_total, Ordering::Relaxed);
        // Some codecs accept writes without touching a Tokio I/O budget.
        tokio::task::consume_budget().await;
    }

    wr.flush().await.map_err(write_error)?;
    wr.shutdown().await.map_err(write_error)
}

/// Relay a TCP connection between client and proxy.
///
/// This is the core forwarding function. It reads from the client and
/// writes to the proxy, and vice versa, until either side closes.
///
/// Both sides are generic over the async I/O traits so they can be plain
/// TCP sockets or TLS-wrapped streams (or boxed trait objects).
pub async fn relay_tcp<S1, S2>(
    mut client: S1,
    mut proxy: S2,
    client_addr: SocketAddr,
    target_addr: SocketAddr,
) -> anyhow::Result<RelayStats>
where
    S1: AsyncRead + AsyncWrite + Send + Unpin,
    S2: AsyncRead + AsyncWrite + Send + Unpin,
{
    let start = tokio::time::Instant::now();

    debug!("TCP relay started: {} → {}", client_addr, target_addr);

    let result = copy_phase(&mut client, &mut proxy, None).await;
    // A borrowed socket may still need a half-close on exit. Poll once to
    // bound cleanup even when a protocol shutdown is backpressured.
    let _ = client.shutdown().now_or_never();
    let _ = proxy.shutdown().now_or_never();
    relay_outcome(result, start, client_addr, target_addr)
}

pub(crate) async fn relay_plain_proxy<C: AsyncRead + AsyncWrite + Send + Unpin>(
    client: C,
    mut proxy: honk_outbound::ProxyStream,
    client_addr: SocketAddr,
    target_addr: SocketAddr,
    progress: RelayProgress,
) -> anyhow::Result<RelayStats> {
    if let Some(buffered) = proxy.buffered_duplex_mut() {
        relay_buffered(client, buffered, client_addr, target_addr, &progress).await
    } else {
        splice::relay_auto(
            client,
            proxy.stream,
            client_addr,
            target_addr,
            Some(progress),
        )
        .await
    }
}

async fn relay_buffered<C: AsyncRead + AsyncWrite + Send + Unpin>(
    mut client: C,
    proxy: &mut dyn honk_outbound::proxy::BufferedDuplex,
    client_addr: SocketAddr,
    target_addr: SocketAddr,
    progress: &RelayProgress,
) -> anyhow::Result<RelayStats> {
    let start = tokio::time::Instant::now();
    let proxy = Mutex::new(proxy);
    let result = {
        let (cr, mut cw) = tokio::io::split(&mut client);
        let (mut cr, mut pw) = relay_io_pair(cr, ProxyWrite(&proxy), progress);
        let (up, down) = (CopyProgress::default(), CopyProgress::default());
        let eof = tokio::sync::Notify::new();
        let upload = copy_way(&mut cr, &mut pw, &up, &eof, true, None, (|| {}, |_| {}));
        let download = buffered_download(&proxy, &mut cw, &down, &eof, progress);
        join_copy(upload, download, &up, &down, &eof, None, || 0).await
    };
    let _ = client.shutdown().now_or_never();
    let _ = proxy.into_inner().shutdown().now_or_never();
    relay_outcome(
        result.map(|(bytes, _)| bytes),
        start,
        client_addr,
        target_addr,
    )
}

async fn buffered_download<W: AsyncWrite + Unpin>(
    proxy: &Mutex<&mut dyn honk_outbound::proxy::BufferedDuplex>,
    cw: &mut W,
    down: &CopyProgress,
    eof: &tokio::sync::Notify,
    live: &RelayProgress,
) -> Result<(), RelayError> {
    let client_err = |e| RelayError::new(e, true);
    let mut first = live.first_response.as_deref();
    let (mut written, mut seen_read) = (0u64, 0u64);
    cw.flush().await.map_err(client_err)?;
    loop {
        let n = std::future::poll_fn(|cx| {
            loop {
                let mut p = proxy.lock();
                let buf = match Pin::new(&mut **p).poll_fill_buf(cx) {
                    Poll::Pending => {
                        drop(p);
                        ready!(Pin::new(&mut *cw).poll_flush(cx)).map_err(client_err)?;
                        return Poll::Pending;
                    }
                    Poll::Ready(r) => r.map_err(|e| RelayError::new(e, false))?,
                };
                if buf.is_empty() {
                    return Poll::Ready(Ok(0));
                }
                let delta = (written + buf.len() as u64).saturating_sub(seen_read);
                if delta != 0 {
                    seen_read += delta;
                    down.read.store(seen_read, Ordering::Relaxed);
                    live.download.fetch_add(delta, Ordering::Relaxed);
                    if let Some(outbound) = &live.outbound {
                        outbound.rx_bytes.fetch_add(delta, Ordering::Relaxed);
                    }
                    if let Some(notify) = first.take() {
                        // Observation may call user code. Reborrow the same unconsumed slice afterward.
                        drop(p);
                        notify();
                        continue;
                    }
                }
                let n = ready!(Pin::new(&mut *cw).poll_write(cx, buf)).map_err(client_err)?;
                if n == 0 {
                    return Poll::Ready(Err(client_err(io::ErrorKind::WriteZero.into())));
                }
                Pin::new(&mut **p).consume(n);
                return Poll::Ready(Ok(n));
            }
        })
        .await?;
        if n == 0 {
            eof.notify_one();
            break;
        }
        if let Some(notify) = &live.on_transfer {
            notify(0, n as u64);
        }
        written += n as u64;
        down.written.store(written, Ordering::Relaxed);
        tokio::task::consume_budget().await;
    }
    cw.flush().await.map_err(client_err)?;
    cw.shutdown().await.map_err(client_err)
}

#[cfg(packet_datapath)]
#[derive(Debug, thiserror::Error)]
#[error("packet relay drain stalled")]
pub(crate) struct DrainExpired;

// The same task polls both halves. Each guard covers just one I/O poll.
#[cfg(packet_datapath)]
struct ProxyRead<'a, S>(&'a Mutex<S>);

#[cfg(packet_datapath)]
impl<S: AsyncRead + Unpin> AsyncRead for ProxyRead<'_, S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0.lock()).poll_read(cx, buf)
    }
}

struct ProxyWrite<'a, S>(&'a Mutex<S>);

impl<S: AsyncWrite + Unpin> AsyncWrite for ProxyWrite<'_, S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.0.lock()).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0.lock()).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.0.lock()).poll_shutdown(cx)
    }
}

#[cfg(packet_datapath)]
pub(crate) trait DownloadSink {
    fn writer(&mut self) -> &mut (impl AsyncWrite + Send + Unpin);
    fn poll_read_from<R: AsyncRead + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        rd: &mut R,
    ) -> Poll<io::Result<usize>>;
    fn poll_publish(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>>;
}

#[cfg(packet_datapath)]
async fn download_way<R: AsyncRead + Unpin, W: DownloadSink>(
    rd: &mut R,
    wr: &mut W,
    progress: &CopyProgress,
    eof: &tokio::sync::Notify,
    mut on_read: impl FnMut(),
) -> Result<(), RelayError> {
    let upstream = |e| RelayError::new(e, false);
    let client = |e| RelayError::new(e, true);
    let mut written = 0;
    loop {
        let read = std::future::poll_fn(|cx| match wr.poll_read_from(cx, rd) {
            Poll::Ready(r) => Poll::Ready(r.map_err(upstream)),
            Poll::Pending => {
                ready!(Pin::new(wr.writer()).poll_flush(cx)).map_err(client)?;
                Poll::Pending
            }
        })
        .await?;
        if read == 0 {
            eof.notify_one();
            break;
        }
        on_read();
        progress
            .read
            .store(written + read as u64, Ordering::Relaxed);
        let mut left = read;
        while left != 0 {
            let n = std::future::poll_fn(|cx| wr.poll_publish(cx))
                .await
                .map_err(client)?;
            if n == 0 {
                return Err(client(io::ErrorKind::WriteZero.into()));
            }
            left -= n;
            written += n as u64;
            progress.written.store(written, Ordering::Relaxed);
        }
        tokio::task::consume_budget().await;
    }
    wr.writer().flush().await.map_err(client)?;
    wr.writer().shutdown().await.map_err(client)
}

#[cfg(all(test, packet_datapath))]
impl<W: DownloadSink> DownloadSink for RelayIo<W> {
    fn writer(&mut self) -> &mut (impl AsyncWrite + Send + Unpin) {
        self.inner.writer()
    }
    fn poll_read_from<R: AsyncRead + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        rd: &mut R,
    ) -> Poll<io::Result<usize>> {
        self.inner.poll_read_from(cx, rd)
    }
    fn poll_publish(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let n = ready!(self.inner.poll_publish(cx))?;
        self.transferred(n);
        Poll::Ready(Ok(n))
    }
}

#[cfg(packet_datapath)]
pub(crate) async fn relay_remote_tcp<R, W, S>(
    (mut client_rd, mut client_wr): (R, W),
    proxy: S,
    (client_addr, target_addr): (SocketAddr, SocketAddr),
    progress: &RelayProgress,
    accepted_download: impl Fn() -> u64 + Send,
) -> anyhow::Result<RelayStats>
where
    R: AsyncBufRead + Send + Unpin,
    W: DownloadSink + Send + Unpin,
    S: AsyncRead + AsyncWrite + Send + Unpin,
{
    let start = tokio::time::Instant::now();
    let mut first_response = progress.first_response.as_ref();
    let on_reply = move || {
        if let Some(callback) = first_response.take() {
            callback();
        }
    };
    let on_upload = |bytes| {
        progress.upload.fetch_add(bytes, Ordering::Relaxed);
        if let Some(outbound) = &progress.outbound {
            outbound.tx_bytes.fetch_add(bytes, Ordering::Relaxed);
        }
        if let Some(callback) = &progress.on_transfer {
            callback(bytes, 0);
        }
    };
    let proxy = Mutex::new(proxy);
    let mut proxy_rd = ProxyRead(&proxy);
    let mut proxy_wr = ProxyWrite(&proxy);
    let upload = CopyProgress::default();
    let download = CopyProgress::default();
    let eof = tokio::sync::Notify::new();
    let c2p = copy_buf_way(&mut client_rd, &mut proxy_wr, &upload, &eof, on_upload);
    let p2c = download_way(&mut proxy_rd, &mut client_wr, &download, &eof, on_reply);
    let result = join_copy(c2p, p2c, &upload, &download, &eof, None, accepted_download).await;
    let _ = client_wr.writer().shutdown().now_or_never();
    let _ = proxy.into_inner().shutdown().now_or_never();
    let result = match result {
        Ok((_, true)) => return Err(DrainExpired.into()),
        result => result.map(|(bytes, _)| bytes),
    };
    relay_outcome(result, start, client_addr, target_addr)
}

/// Copies both directions until they finish or, with an armed `park`, until
/// one direction takes it. A parked phase shuts nothing down.
async fn copy_phase<S1, S2>(
    client: &mut S1,
    proxy: &mut S2,
    park: Option<&Park<'_>>,
) -> Result<(u64, u64), RelayError>
where
    S1: AsyncRead + AsyncWrite + Send + Unpin,
    S2: AsyncRead + AsyncWrite + Send + Unpin,
{
    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut pr, mut pw) = tokio::io::split(proxy);
    let upload = CopyProgress::default();
    let download = CopyProgress::default();
    let eof = tokio::sync::Notify::new();
    let c2p = copy_way(&mut cr, &mut pw, &upload, &eof, true, park, (|| {}, |_| {}));
    let p2c = copy_way(
        &mut pr,
        &mut cw,
        &download,
        &eof,
        false,
        park,
        (|| {}, |_| {}),
    );
    join_copy(c2p, p2c, &upload, &download, &eof, park, || 0)
        .await
        .map(|(bytes, _)| bytes)
}

async fn join_copy(
    c2p: impl Future<Output = Result<(), RelayError>>,
    p2c: impl Future<Output = Result<(), RelayError>>,
    upload: &CopyProgress,
    download: &CopyProgress,
    eof: &tokio::sync::Notify,
    park: Option<&Park<'_>>,
    accepted_download: impl Fn() -> u64,
) -> Result<((u64, u64), bool), RelayError> {
    tokio::pin!(c2p, p2c);
    let parked = || park.is_some_and(Park::taken);
    let copy = async {
        tokio::select! {
            result = &mut c2p => {
                result?;
                if !parked() { p2c.await?; }
            }
            result = &mut p2c => {
                result?;
                if !parked() { c2p.await?; }
            }
        }
        Ok::<(), RelayError>(())
    };
    let cutoff = async {
        // SPSC writes finish when queued, so also count the owner's later TCP writes.
        eof.notified().await;
        drain::drain_copy_idle(upload, download, accepted_download).await;
    };
    // A pending codec can exhaust the copy task's budget before the timer is polled.
    let expired = tokio::select! {
        biased;
        result = copy => { result?; false },
        () = tokio::task::unconstrained(cutoff) => true,
    };
    let bytes = (
        upload.written.load(Ordering::Relaxed),
        download.written.load(Ordering::Relaxed),
    );
    Ok((bytes, expired))
}

fn relay_outcome(
    result: Result<(u64, u64), RelayError>,
    start: tokio::time::Instant,
    client_addr: SocketAddr,
    target_addr: SocketAddr,
) -> anyhow::Result<RelayStats> {
    let duration_ms = start.elapsed().as_millis() as u64;
    match result {
        Ok((c2p_bytes, p2c_bytes)) => {
            let stats = RelayStats {
                client_to_proxy: c2p_bytes,
                proxy_to_client: p2c_bytes,
                total_bytes: c2p_bytes + p2c_bytes,
                duration_ms,
            };

            debug!(
                "TCP relay complete: {} → {} ({} bytes in {}ms)",
                client_addr, target_addr, stats.total_bytes, duration_ms
            );

            Ok(stats)
        }
        Err(e) => Err(e.into_anyhow()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    };
    use std::task::{Context, Poll};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::timeout;

    #[tokio::test]
    async fn saturated_relay_keeps_large_frames_and_partial_write_integrity() {
        struct FramedWriter {
            bytes: Vec<u8>,
            sizes: Vec<usize>,
            limit: usize,
            pending: bool,
        }

        impl AsyncWrite for FramedWriter {
            fn poll_write(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &[u8],
            ) -> std::task::Poll<std::io::Result<usize>> {
                self.pending = !self.pending;
                if self.pending {
                    cx.waker().wake_by_ref();
                    return std::task::Poll::Pending;
                }
                let n = buf.len().min(self.limit);
                self.bytes.extend_from_slice(&buf[..n]);
                self.sizes.push(n);
                std::task::Poll::Ready(Ok(n))
            }

            fn poll_flush(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }

            fn poll_shutdown(
                self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
        }

        let payload: Vec<u8> = (0..3 * u16::MAX as usize).map(|n| n as u8).collect();
        for limit in [u16::MAX as usize, 4093] {
            let mut source = payload.as_slice();
            let mut writer = FramedWriter {
                bytes: Vec::new(),
                sizes: Vec::new(),
                limit,
                pending: false,
            };
            let progress = CopyProgress::default();
            copy_way(
                &mut source,
                &mut writer,
                &progress,
                &tokio::sync::Notify::new(),
                true,
                None,
                (|| {}, |_| {}),
            )
            .await
            .unwrap();
            assert_eq!(writer.bytes, payload);
            let len = payload.len() as u64;
            assert_eq!(progress.snapshot(), (len, len));
            if limit == u16::MAX as usize {
                // One small frame while the flow proves itself bulk, then full ones.
                let sizes = &writer.sizes;
                assert_eq!(sizes[0], RELAY_BUF_MIN);
                assert!(
                    sizes[1..sizes.len() - 1]
                        .iter()
                        .all(|&size| size == RELAY_BUF_SIZE),
                    "saturated data must not fragment into small frames: {sizes:?}"
                );
            }
        }
    }

    /// Reports the buffer room each `poll_read` is offered and serves scripted
    /// reads: a size, or `FILL` to saturate whatever room it gets.
    struct Scripted {
        reads: std::collections::VecDeque<usize>,
        offered: Vec<usize>,
    }

    const FILL: usize = usize::MAX;

    impl AsyncRead for Scripted {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            self.offered.push(buf.remaining());
            if let Some(read) = self.reads.pop_front() {
                let read = read.min(buf.remaining());
                buf.put_slice(&vec![7; read]);
            }
            std::task::Poll::Ready(Ok(()))
        }
    }

    async fn offered_room(reads: &[usize]) -> Vec<usize> {
        let mut source = Scripted {
            reads: reads.iter().copied().collect(),
            offered: Vec::new(),
        };
        copy_way(
            &mut source,
            &mut tokio::io::sink(),
            &CopyProgress::default(),
            &tokio::sync::Notify::new(),
            true,
            None,
            (|| {}, |_| {}),
        )
        .await
        .unwrap();
        source.offered
    }

    #[tokio::test]
    async fn chatty_flows_keep_the_small_buffer_and_bulk_flows_grow_once() {
        let chatty = offered_room(&[1000; 50]).await;
        assert!(
            chatty.iter().all(|&room| room == RELAY_BUF_MIN),
            "{chatty:?}"
        );

        let bulk = offered_room(&[FILL, 100, 100]).await;
        assert_eq!(bulk[0], RELAY_BUF_MIN);
        assert!(
            bulk[1..].iter().all(|&room| room == RELAY_BUF_SIZE),
            "{bulk:?}"
        );
    }

    const IDLE: Duration = RELAY_BUF_IDLE_SHRINK;

    struct RoomReader(tokio::io::DuplexStream, Arc<AtomicUsize>);

    impl AsyncRead for RoomReader {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let room = buf.remaining();
            let before = buf.filled().len();
            let poll = Pin::new(&mut self.0).poll_read(cx, buf);
            if matches!(poll, Poll::Ready(Ok(()))) && buf.filled().len() > before {
                self.1.store(room, Ordering::Relaxed);
            }
            poll
        }
    }

    struct Feeder {
        tx: tokio::io::DuplexStream,
        room: Arc<AtomicUsize>,
        sent: Vec<u8>,
    }

    impl Feeder {
        fn new() -> (Self, RoomReader) {
            let (tx, rx) = tokio::io::duplex(RELAY_BUF_SIZE);
            let room = Arc::new(AtomicUsize::new(0));
            let reader = RoomReader(rx, room.clone());
            (
                Self {
                    tx,
                    room,
                    sent: Vec::new(),
                },
                reader,
            )
        }

        async fn send<T>(&mut self, fut: Pin<&mut impl Future<Output = T>>, len: usize) -> usize {
            let start = self.sent.len();
            self.sent.extend((start..start + len).map(|i| i as u8));
            self.tx.write_all(&self.sent[start..]).await.unwrap();
            assert!(futures::poll!(fut).is_pending());
            self.room.swap(0, Ordering::Relaxed)
        }

        fn eof(self) -> Vec<u8> {
            self.sent
        }
    }

    async fn wait<T>(fut: Pin<&mut impl Future<Output = T>>, duration: Duration) {
        tokio::select! {
            biased;
            () = tokio::time::sleep(duration) => {}
            _ = fut => panic!("future ended before {duration:?}"),
        }
    }

    async fn run_copy_way<W: AsyncWrite + Unpin>(mut rd: RoomReader, mut wr: W) -> W {
        copy_way(
            &mut rd,
            &mut wr,
            &CopyProgress::default(),
            &tokio::sync::Notify::new(),
            true,
            None,
            (|| {}, |_| {}),
        )
        .await
        .unwrap();
        wr
    }

    #[tokio::test(start_paused = true)]
    async fn expanded_buffer_shrinks_after_idle_window_and_reexpands_on_bulk_read() {
        // 59 s idle must not shrink prematurely.
        {
            let (mut feed, rd) = Feeder::new();
            let copy = run_copy_way(rd, Vec::new());
            tokio::pin!(copy);

            assert_eq!(feed.send(copy.as_mut(), RELAY_BUF_MIN).await, RELAY_BUF_MIN);
            wait(copy.as_mut(), IDLE - Duration::from_secs(1)).await;
            assert_eq!(feed.send(copy.as_mut(), 16).await, RELAY_BUF_SIZE);
            let sent = feed.eof();
            assert_eq!(copy.await, sent);
        }

        // 60 s idle shrinks in place; a small read stays small; a full read re-expands.
        {
            let (mut feed, rd) = Feeder::new();
            let copy = run_copy_way(rd, Vec::new());
            tokio::pin!(copy);

            assert_eq!(feed.send(copy.as_mut(), RELAY_BUF_MIN).await, RELAY_BUF_MIN);
            wait(copy.as_mut(), IDLE + Duration::from_millis(1)).await;
            assert_eq!(feed.send(copy.as_mut(), 100).await, RELAY_BUF_MIN);
            assert_eq!(feed.send(copy.as_mut(), RELAY_BUF_MIN).await, RELAY_BUF_MIN);
            assert_eq!(feed.send(copy.as_mut(), 100).await, RELAY_BUF_SIZE);
            let sent = feed.eof();
            assert_eq!(copy.await, sent);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn active_expanded_flow_keeps_large_buffer_and_rearms_waker_for_later_idle() {
        let (mut feed, rd) = Feeder::new();
        let copy = run_copy_way(rd, Vec::new());
        tokio::pin!(copy);

        assert_eq!(feed.send(copy.as_mut(), RELAY_BUF_MIN).await, RELAY_BUF_MIN);
        for _ in 0..6 {
            wait(copy.as_mut(), IDLE / 2 + Duration::from_millis(1)).await;
            assert_eq!(feed.send(copy.as_mut(), 64).await, RELAY_BUF_SIZE);
        }
        wait(copy.as_mut(), IDLE * 2 + Duration::from_millis(10)).await;
        assert_eq!(feed.send(copy.as_mut(), 16).await, RELAY_BUF_MIN);
        let sent = feed.eof();
        assert_eq!(copy.await, sent);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_shrink_respects_pending_flush_vision_park_and_eof_drain() {
        // Pending flush blocks shrink without losing buffered bytes or the timer wakeup.
        {
            let (mut feed, rd) = Feeder::new();
            let (dst, mut out) = tokio::io::duplex(RELAY_BUF_MIN);
            let copy = run_copy_way(rd, BufWriter::with_capacity(64, dst));
            tokio::pin!(copy);

            assert_eq!(feed.send(copy.as_mut(), RELAY_BUF_MIN).await, RELAY_BUF_MIN);
            assert_eq!(feed.send(copy.as_mut(), 16).await, RELAY_BUF_SIZE);
            wait(copy.as_mut(), IDLE * 2 + Duration::from_millis(2)).await;

            let mut received = vec![0; RELAY_BUF_MIN];
            out.read_exact(&mut received).await.unwrap();
            assert!(out.read_u8().now_or_never().is_none());
            assert!(futures::poll!(copy.as_mut()).is_pending());
            let mut held = [0; 16];
            out.read_exact(&mut held).await.unwrap();
            received.extend_from_slice(&held);

            assert_eq!(feed.send(copy.as_mut(), 16).await, RELAY_BUF_SIZE);
            wait(copy.as_mut(), IDLE * 2 + Duration::from_millis(2)).await;
            assert_eq!(feed.send(copy.as_mut(), 16).await, RELAY_BUF_MIN);
            let sent = feed.eof();
            copy.await;
            out.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, sent);
        }

        // Vision Park handoff succeeds after in-place shrink with waiting preserved.
        {
            let ready = AtomicBool::new(false);
            let gate = || ready.load(Ordering::Relaxed);
            let park = Park {
                gate: &gate,
                waiting: Default::default(),
                taken: AtomicBool::new(false),
            };
            let (mut feed, rd) = Feeder::new();
            let (mut app_rx, client_wr) = tokio::io::duplex(64);
            let (mut proxy, mut peer) = tokio::io::duplex(16 * 1024);
            let mut client = tokio::io::join(rd, client_wr);
            let p = copy_phase(&mut client, &mut proxy, Some(&park));
            tokio::pin!(p);

            assert_eq!(feed.send(p.as_mut(), RELAY_BUF_MIN).await, RELAY_BUF_MIN);
            wait(p.as_mut(), IDLE + Duration::from_millis(1)).await;
            assert!(park.waiting[Park::side(true)].load(Ordering::Relaxed) && !park.taken());

            ready.store(true, Ordering::Relaxed);
            peer.write_all(b"down").await.unwrap();
            let stats = timeout(Duration::from_secs(1), p).await.unwrap().unwrap();
            assert_eq!(stats, (RELAY_BUF_MIN as u64, 4));
            assert!(park.taken());
            let (mut reply, mut uploaded) = ([0; 4], vec![0; RELAY_BUF_MIN]);
            app_rx.read_exact(&mut reply).await.unwrap();
            peer.read_exact(&mut uploaded).await.unwrap();
            assert_eq!((&reply[..], uploaded), (&b"down"[..], feed.eof()));
        }

        // EOF after idle shrink still bounds a silent peer via drain_copy_idle.
        {
            let (mut feed, rd) = Feeder::new();
            let (_app_rx, client_wr) = tokio::io::duplex(64);
            let (mut proxy, mut peer) = tokio::io::duplex(16 * 1024);
            let mut client = tokio::io::join(rd, client_wr);
            let p = copy_phase(&mut client, &mut proxy, None);
            tokio::pin!(p);

            assert_eq!(feed.send(p.as_mut(), RELAY_BUF_MIN).await, RELAY_BUF_MIN);
            wait(p.as_mut(), IDLE + Duration::from_millis(1)).await;
            assert_eq!(feed.send(p.as_mut(), 100).await, RELAY_BUF_MIN);

            let eof_at = tokio::time::Instant::now();
            let sent = feed.eof();
            let stats = timeout(DRAIN_DEADLINE * 3, p).await.unwrap().unwrap();
            assert_eq!(stats, (sent.len() as u64, 0));
            let drained = eof_at.elapsed();
            assert!(
                (DRAIN_DEADLINE..DRAIN_DEADLINE * 2).contains(&drained),
                "{drained:?}"
            );
            let mut received = Vec::new();
            peer.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, sent);
        }
    }

    #[tokio::test]
    async fn relay_tcp_flushes_buffered_request_without_client_eof() {
        tokio::time::timeout(Duration::from_secs(2), async {
            let (mut client, relay_client) = tokio::io::duplex(64);
            let (relay_proxy, mut peer) = tokio::io::duplex(64);
            let address = "127.0.0.1:1".parse().unwrap();
            let (stats, (), ()) = tokio::join!(
                relay_tcp(
                    BufWriter::new(relay_client),
                    BufWriter::new(relay_proxy),
                    address,
                    address,
                ),
                async move {
                    client.write_all(b"ping").await.unwrap();
                    let mut reply = [0; 4];
                    client.read_exact(&mut reply).await.unwrap();
                    assert_eq!(&reply, b"pong");
                    client.shutdown().await.unwrap();
                },
                async move {
                    let mut request = [0; 4];
                    peer.read_exact(&mut request).await.unwrap();
                    assert_eq!(&request, b"ping");
                    peer.write_all(b"pong").await.unwrap();
                    peer.shutdown().await.unwrap();
                },
            );
            let stats = stats.unwrap();
            assert_eq!(stats.client_to_proxy, 4);
            assert_eq!(stats.proxy_to_client, 4);
        })
        .await
        .expect("buffered request/response stalled before client EOF");
    }

    async fn trojan_grpc_request_response(sniffed: bool) {
        use honk_config::node::{Node, OutboundConfig, TrojanConfig};
        use honk_outbound::proxy::{TcpOutbound, trojan::TrojanHandler};

        tokio::time::timeout(Duration::from_secs(5), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut connection = h2::server::handshake(tcp).await.unwrap();
                let (request, mut respond) = connection.accept().await.unwrap().unwrap();
                let response = http::Response::builder()
                    .status(200)
                    .header("content-type", "application/grpc")
                    .body(())
                    .unwrap();
                let mut response = respond.send_response(response, false).unwrap();
                response
                    .send_data(bytes::Bytes::from_static(b"\0\0\0\0\x07\x0a\x05ready"), false)
                    .unwrap();
                let exchange = async move {
                    // Empty-password Trojan CONNECT to 1.2.3.4:53, then one request.
                    let expected = b"\0\0\0\0\x46\x0a\x44d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f\r\n\x01\x01\x01\x02\x03\x04\0\x35\r\n\0\0\0\0\x06\x0a\x04ping";
                    let mut body = request.into_body();
                    let mut received = Vec::new();
                    while received.len() < expected.len() {
                        let data = body.data().await.unwrap().unwrap();
                        received.extend_from_slice(&data);
                        body.flow_control().release_capacity(data.len()).unwrap();
                    }
                    assert_eq!(received, expected);
                    assert!(!body.is_end_stream(), "request must arrive before client EOF");
                    response
                        .send_data(bytes::Bytes::from_static(b"\0\0\0\0\x06\x0a\x04pong"), true)
                        .unwrap();
                    drop(response);
                    while let Some(data) = body.data().await {
                        assert!(data.unwrap().is_empty(), "request must not be replayed");
                    }
                };
                tokio::join!(exchange, async move {
                    while connection.accept().await.is_some() {}
                });
            };
            let client = async move {
                let mut node = Node {
                    address: address.ip().to_string(),
                    port: address.port(),
                    outbound: OutboundConfig::Trojan(TrojanConfig::default()),
                    ..Default::default()
                };
                node.transport_mut().unwrap().transport = "grpc".into();
                let target = "1.2.3.4:53".parse().unwrap();
                let tcp = TcpStream::connect(address).await.unwrap();
                let mut proxy = TrojanHandler::new()
                    .dial_with_tcp(&node, target, None, tcp, Duration::from_secs(2))
                    .await
                    .unwrap();
                // Consume startup SETTINGS before queuing the request: its ACK
                // must not accidentally flush application bytes for the relay.
                let mut ready = [0; 5];
                proxy.stream.read_exact(&mut ready).await.unwrap();
                assert_eq!(&ready, b"ready");

                let (mut client, mut relay_client) = tokio::io::duplex(64);
                client.write_all(b"ping").await.unwrap();
                if sniffed {
                    let mut prefix = [0; 4];
                    relay_client.read_exact(&mut prefix).await.unwrap();
                    proxy.stream.write_all(&prefix).await.unwrap();
                }
                let upload = Arc::new(AtomicU64::new(0));
                let download = Arc::new(AtomicU64::new(0));
                let responses = Arc::new(AtomicUsize::new(0));
                let first_response = responses.clone();
                let (stats, ()) = tokio::join!(
                    splice::relay_auto(
                        relay_client,
                        proxy.stream,
                        address,
                        target,
                        Some(RelayProgress {
                            upload: upload.clone(),
                            download: download.clone(),
                            outbound: None,
                            first_response: Some(Arc::new(move || {
                                first_response.fetch_add(1, Ordering::Relaxed);
                            })),
                            on_transfer: None,
                        }),
                    ),
                    async move {
                        let mut reply = [0; 4];
                        client.read_exact(&mut reply).await.unwrap();
                        assert_eq!(&reply, b"pong");
                        client.shutdown().await.unwrap();
                    },
                );
                let stats = stats.unwrap();
                let copied_upload = if sniffed { 0 } else { 4 };
                assert_eq!(stats.client_to_proxy, copied_upload);
                assert_eq!(stats.proxy_to_client, 4);
                assert_eq!(upload.load(Ordering::Relaxed), copied_upload);
                assert_eq!(download.load(Ordering::Relaxed), 4);
                assert_eq!(responses.load(Ordering::Relaxed), 1);
            };
            tokio::join!(server, client);
        })
        .await
        .expect("Trojan gRPC request stalled before client EOF");
    }

    #[tokio::test]
    async fn relay_auto_flushes_trojan_grpc_request_without_client_eof() {
        trojan_grpc_request_response(false).await;
    }

    #[tokio::test]
    async fn relay_auto_flushes_trojan_grpc_sniff_prefix_without_more_input() {
        trojan_grpc_request_response(true).await;
    }

    /// A silent peer must not pin the copy relay forever either: after the
    /// client EOFs, the surviving direction is cut at the drain deadline.
    #[tokio::test]
    async fn test_relay_tcp_drain_deadline_reaps_silent_peer() {
        // Blackhole: accept and hold the socket, never read or write.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                std::mem::forget(stream);
            }
        });
        let front_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front = front_listener.local_addr().unwrap();
        let relay = tokio::spawn(async move {
            let (client, client_addr) = front_listener.accept().await.unwrap();
            let upstream = TcpStream::connect(backend).await.unwrap();
            relay_tcp(client, upstream, client_addr, backend)
                .await
                .unwrap()
        });

        let mut client = TcpStream::connect(front).await.unwrap();
        let payload = vec![7u8; 64 * 1024];
        client.write_all(&payload).await.unwrap();
        client.shutdown().await.unwrap();

        let stats = tokio::time::timeout(std::time::Duration::from_secs(5), relay)
            .await
            .expect("relay pinned by silent peer")
            .unwrap();
        assert_eq!(stats.client_to_proxy, payload.len() as u64);
    }

    /// A survivor that keeps making progress past the deadline must not be
    /// cut: the deadline counts idle time, not total time.
    #[tokio::test]
    async fn test_relay_tcp_drain_tolerates_slow_active_survivor() {
        const CHUNKS: usize = 6;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut sink = Vec::new();
            stream.read_to_end(&mut sink).await.unwrap();
            // Outlast several drain deadlines (500ms in tests) while always
            // staying within one deadline of the previous chunk.
            for _ in 0..CHUNKS {
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                stream.write_all(&[9u8; 1024]).await.unwrap();
            }
        });
        let front_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front = front_listener.local_addr().unwrap();
        let relay = tokio::spawn(async move {
            let (client, client_addr) = front_listener.accept().await.unwrap();
            let upstream = TcpStream::connect(backend).await.unwrap();
            relay_tcp(client, upstream, client_addr, backend)
                .await
                .unwrap()
        });

        let mut client = TcpStream::connect(front).await.unwrap();
        client.write_all(&[7u8; 4096]).await.unwrap();
        client.shutdown().await.unwrap();

        let stats = tokio::time::timeout(std::time::Duration::from_secs(10), relay)
            .await
            .expect("active survivor was cut at the deadline")
            .unwrap();
        assert_eq!(stats.proxy_to_client, (CHUNKS * 1024) as u64);
    }

    /// When the drain does cut a stalled survivor, the stats keep the
    /// bytes it moved before stalling instead of reporting zero.
    #[tokio::test]
    async fn test_relay_tcp_drain_cut_reports_progress_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut sink = Vec::new();
            stream.read_to_end(&mut sink).await.unwrap();
            stream.write_all(&[9u8; 4096]).await.unwrap();
            // Then go silent forever: the drain must cut us, not pin.
            std::mem::forget(stream);
        });
        let front_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front = front_listener.local_addr().unwrap();
        let relay = tokio::spawn(async move {
            let (client, client_addr) = front_listener.accept().await.unwrap();
            let upstream = TcpStream::connect(backend).await.unwrap();
            relay_tcp(client, upstream, client_addr, backend)
                .await
                .unwrap()
        });

        let mut client = TcpStream::connect(front).await.unwrap();
        client.write_all(&[7u8; 1024]).await.unwrap();
        client.shutdown().await.unwrap();

        let stats = tokio::time::timeout(std::time::Duration::from_secs(5), relay)
            .await
            .expect("relay pinned by stalled survivor")
            .unwrap();
        assert_eq!(stats.proxy_to_client, 4096);
    }

    #[tokio::test]
    async fn native_copy_accounting_survives_error_and_cancellation() {
        use std::sync::{
            Arc,
            atomic::{AtomicU64, Ordering},
        };
        for cancel in [false, true] {
            let (mut client, relayed_client) = tokio::io::duplex(64);
            let (upstream, mut peer) = tokio::io::duplex(64);
            let upload = Arc::new(AtomicU64::new(0));
            let aggregate = Arc::new(crate::stats::OutboundTracker::new());
            aggregate.tx_bytes.store(17, Ordering::Relaxed);
            let progress = RelayProgress {
                upload: upload.clone(),
                download: Arc::new(AtomicU64::new(0)),
                outbound: Some(aggregate.clone()),
                first_response: None,
                on_transfer: None,
            };
            client.write_all(b"abcdef").await.unwrap();
            let mut peer = if cancel {
                Some(&mut peer)
            } else {
                drop(peer);
                None
            };
            let task = tokio::spawn(splice::relay_auto(
                relayed_client,
                upstream,
                "127.0.0.1:1".parse().unwrap(),
                "127.0.0.1:2".parse().unwrap(),
                Some(progress),
            ));
            if let Some(peer) = peer.as_mut() {
                let mut received = [0; 6];
                peer.read_exact(&mut received).await.unwrap();
                assert_eq!(&received, b"abcdef");
                task.abort();
                assert!(task.await.unwrap_err().is_cancelled());
            } else {
                assert!(task.await.unwrap().is_err());
            }
            assert_eq!(upload.load(Ordering::Relaxed), 6);
            assert_eq!(aggregate.tx_bytes.load(Ordering::Relaxed), 23);
        }
    }
}
