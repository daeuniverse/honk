use std::{
    future::poll_fn,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Duration,
};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::{
    config::QuicClientConfig,
    core::QuicConnStats,
    driver::{Admission, Driver, Shared, shutdown_driver},
    error::{ConnectionError, QuicHandshakeData, SendDatagramError, StreamError},
    io::{DirectUdp, DriverIo, PacketTransportIo, UdpFilter},
};
use crate::{
    proxy::PacketTransport,
    runtime::{SharedTask, TaskOwner},
    util::SocketAdmission,
};

struct ConnectionOwner {
    shared: Arc<Shared>,
    task: SharedTask,
}
impl Drop for ConnectionOwner {
    fn drop(&mut self) {
        self.shared.close(0, b"dropped");
    }
}

#[derive(Clone)]
pub struct QuicConnection(Arc<ConnectionOwner>);

struct ConnectionCloseGuard(Option<QuicConnection>);
impl Drop for ConnectionCloseGuard {
    fn drop(&mut self) {
        if let Some(conn) = self.0.take() {
            conn.0.task.abort();
        }
    }
}

impl std::fmt::Debug for QuicConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("QuicConnection")
            .field(&self.remote_address())
            .finish()
    }
}
impl crate::quic::QuicPathRef<'_> {
    pub(crate) fn poll_applications(
        self,
        cx: &mut Context<'_>,
        session: u32,
        payloads: &[&[u8]],
        header: usize,
        application_max: usize,
        mut encode: impl FnMut(&[u8]) -> Bytes,
    ) -> Poll<Result<usize, crate::proxy::BatchSendError>> {
        use crate::proxy::{BatchSendError, PacketRejection, submit_prefix};
        let shared = self.1.shared();
        let mut core = shared.core.lock();
        let classify =
            |e| BatchSendError::Io(self.0.carrier_fault.classify_io_error(io::Error::other(e)));
        let result = (|| {
            let max = ready!(core.datagram_limit()).map_err(classify)?;
            submit_prefix(payloads, |data| {
                if data.len() > application_max {
                    return Poll::Ready(Err(BatchSendError::Io(
                        PacketRejection::InvalidSize.into(),
                    )));
                }
                if header + data.len() > max {
                    return Poll::Ready(Err(BatchSendError::Fragmented));
                }
                if core.conn.is_dgram_send_queue_full() {
                    return Poll::Pending;
                }
                Poll::Ready(core.queue_datagram(encode(data)).map_err(classify))
            })
        })();
        if result.is_pending() {
            core.waiters
                .datagram_sessions
                .insert(session, cx.waker().clone());
        }
        drop(core);
        if matches!(result, Poll::Ready(Ok(_))) {
            shared.tx_wake.notify_one();
        }
        result
    }
}

impl QuicConnection {
    pub(crate) fn stable_id(&self) -> usize {
        Arc::as_ptr(&self.0) as usize
    }
    pub async fn connect_marked(
        remote: SocketAddr,
        config: Arc<QuicClientConfig>,
        credit: Option<tokio::sync::OwnedSemaphorePermit>,
        owner: Option<&Arc<TaskOwner>>,
    ) -> anyhow::Result<Self> {
        let remote = crate::quic::canonical_direct_peer(remote);
        let bind = async move {
            let (mut socket, admission) = DirectUdp::bind(remote).await?;
            socket.credit = credit;
            Ok((socket, Some(admission)))
        };
        Self::connect_direct(bind, remote, config, owner).await
    }

    pub(super) fn shared(&self) -> &Shared {
        &self.0.shared
    }

    pub(super) async fn connect_direct(
        bind: impl Future<Output = io::Result<(DirectUdp, Option<SocketAdmission>)>>,
        remote: SocketAddr,
        config: Arc<QuicClientConfig>,
        owner: Option<&Arc<TaskOwner>>,
    ) -> anyhow::Result<Self> {
        let epoch = crate::util::current_network_epoch();
        let discovery = config.discover_ech().await?;
        epoch.check()?;
        let (socket, admission) = bind.await?;
        if let Some(token) = &admission {
            token.epoch.check()?;
        }
        Self::connect(
            Driver::with_ech(
                DriverIo::direct(Arc::new(socket)),
                remote,
                config,
                Admission::new(admission),
                &discovery,
            )?,
            owner,
        )
        .await
    }

    pub async fn connect_packet_transport(
        transport: Arc<dyn PacketTransport>,
        remote: SocketAddr,
        config: Arc<QuicClientConfig>,
        metrics_enabled: bool,
        owner: Option<&Arc<TaskOwner>>,
    ) -> anyhow::Result<Self> {
        let io = PacketTransportIo::new(transport, remote, metrics_enabled)?;
        Self::connect(
            Driver::new(DriverIo::packet(io), remote, config, Admission::default())?,
            owner,
        )
        .await
    }

    pub(super) async fn connect(
        driver: Driver,
        owner: Option<&Arc<TaskOwner>>,
    ) -> anyhow::Result<Self> {
        let mut guard = ConnectionCloseGuard(Some(Self::start(driver, owner)?));
        if let Err(err) = guard.0.as_ref().unwrap().shared().handshake().await {
            let _conn = guard.0.take();
            return Err(err.into());
        }
        Ok(guard.0.take().unwrap())
    }

    pub(in crate::quic) fn start_packet(
        transport: Arc<dyn PacketTransport>,
        remote: SocketAddr,
        domain: Option<&str>,
        config: Arc<QuicClientConfig>,
        filter: Option<Box<dyn UdpFilter>>,
        outer_hop: usize,
    ) -> anyhow::Result<Self> {
        let mut io = PacketTransportIo::new(transport, remote, true)?;
        io.outer_hop = Some(outer_hop);
        io.target_domain = domain.map(Box::from);
        let io = DriverIo::packet(io).with_filter(filter);
        Self::start(Driver::new(io, remote, config, Admission::default())?, None)
    }

    pub(in crate::quic) fn start_direct(
        socket: Arc<DirectUdp>,
        remote: SocketAddr,
        config: Arc<QuicClientConfig>,
        discovery: &crate::tls::EchDiscovery,
        admission: SocketAdmission,
        filter: Option<Box<dyn UdpFilter>>,
    ) -> anyhow::Result<Self> {
        Self::start(
            Driver::with_ech(
                DriverIo::direct(socket).with_filter(filter),
                remote,
                config,
                Admission::new(Some(admission)),
                discovery,
            )?,
            None,
        )
    }

    fn start(driver: Driver, owner: Option<&Arc<TaskOwner>>) -> anyhow::Result<Self> {
        let shared = driver.shared();
        let task = driver.start(owner)?;
        let connection = Self(Arc::new(ConnectionOwner { shared, task }));
        #[cfg(feature = "quic-test-support")]
        let _ = crate::quic::testutil::DRIVER_STARTS.try_with(|tx| tx.send(connection.clone()));
        Ok(connection)
    }

    #[cfg(feature = "quic-test-support")]
    pub fn waiting_for_bidi(&self) -> bool {
        self.shared().core.lock().waiters.open_bidi.is_some()
    }

    // Join the failed reader before another handshake starts on the same physical socket.
    pub(in crate::quic) async fn handshake(self, timeout: Duration) -> anyhow::Result<Self> {
        let mut guard = ConnectionCloseGuard(Some(self));
        let conn = guard.0.as_ref().unwrap();
        let status = tokio::time::timeout(timeout, conn.shared().handshake()).await;
        if matches!(status, Ok(Ok(()))) {
            return Ok(guard.0.take().unwrap());
        }
        conn.0.task.abort();
        conn.0.task.join().await;
        match status {
            Err(_) => Err(ConnectionError::TimedOut.into()),
            Ok(Err(e)) => Err(e.into()),
            Ok(Ok(())) => unreachable!(),
        }
    }

    async fn stream(&self, bidi: bool, open: bool) -> Result<u64, ConnectionError> {
        self.shared()
            .wait_for(
                |w| match (open, bidi) {
                    (true, true) => &mut w.open_bidi,
                    (true, false) => &mut w.open_uni,
                    (false, true) => &mut w.accept_bidi,
                    (false, false) => &mut w.accept_uni,
                },
                |c| {
                    if let Some(e) = c.close_reason() {
                        return Poll::Ready(Err(e.clone()));
                    }
                    if c.h3.is_some() {
                        return Poll::Ready(Err(quiche::Error::InvalidState.into()));
                    }
                    let id = if open {
                        c.open_stream(bidi)?
                    } else {
                        c.accept_peer_stream(bidi)
                    };
                    if let Some(id) = id {
                        if open || bidi {
                            c.waiters.send_errors.insert(id, None);
                        }
                        return Poll::Ready(Ok(id));
                    }
                    Poll::Pending
                },
            )
            .await
    }

    fn send_half(&self, id: u64) -> QuicSendStream {
        QuicSendStream {
            conn: self.clone(),
            id,
            state: SendState::Open,
        }
    }
    fn recv_half(&self, id: u64) -> QuicRecvStream {
        QuicRecvStream {
            conn: self.clone(),
            id,
            done: false,
        }
    }
    pub async fn open_bi(&self) -> Result<(QuicSendStream, QuicRecvStream), ConnectionError> {
        let id = self.stream(true, true).await?;
        Ok((self.send_half(id), self.recv_half(id)))
    }
    pub async fn open_uni(&self) -> Result<QuicSendStream, ConnectionError> {
        Ok(self.send_half(self.stream(false, true).await?))
    }
    pub async fn accept_bi(&self) -> Result<(QuicSendStream, QuicRecvStream), ConnectionError> {
        let id = self.stream(true, false).await?;
        Ok((self.send_half(id), self.recv_half(id)))
    }
    pub async fn accept_uni(&self) -> Result<QuicRecvStream, ConnectionError> {
        Ok(self.recv_half(self.stream(false, false).await?))
    }

    pub(crate) fn try_heartbeat(&self, mut frame: Bytes) -> bool {
        let shared = self.shared();
        let r = shared.core.lock().send_datagram(&mut frame);
        if matches!(&r, Poll::Ready(Ok(()))) {
            shared.tx_wake.notify_one();
        }
        !matches!(r, Poll::Ready(Err(SendDatagramError::ConnectionLost(_))))
    }

    pub async fn send_datagram(&self, mut frame: Bytes) -> Result<(), SendDatagramError> {
        self.send_datagram_batch(std::slice::from_mut(&mut frame))
            .await
            .map(|_| ())
    }
    pub(crate) async fn send_datagram_batch(
        &self,
        frames: &mut [Bytes],
    ) -> Result<usize, SendDatagramError> {
        let shared = self.shared();
        let n = shared
            .wait_for(|w| &mut w.dgram_write, |core| core.poll_send_batch(frames))
            .await?;
        shared.tx_wake.notify_one();
        Ok(n)
    }

    pub(crate) fn forget_datagram_writer(&self, session: u32) {
        self.shared()
            .core
            .lock()
            .waiters
            .datagram_sessions
            .remove(&session);
    }

    pub async fn read_datagram(&self) -> Result<Bytes, ConnectionError> {
        self.shared()
            .wait_for(|w| &mut w.dgram_read, |c| c.recv_datagram())
            .await
    }
    /// Append up to `limit` queued datagrams, waiting only for the first one.
    pub async fn read_datagrams(
        &self,
        out: &mut Vec<Bytes>,
        limit: usize,
    ) -> Result<usize, ConnectionError> {
        if limit == 0 {
            return Ok(0);
        }
        self.shared()
            .wait_for(|w| &mut w.dgram_read, |c| c.recv_datagrams(out, limit))
            .await
    }
    pub fn max_datagram_size(&self) -> Option<usize> {
        let c = self.shared().core.lock();
        if c.config.datagrams {
            c.conn.dgram_max_writable_len()
        } else {
            None
        }
    }
    pub fn handshake_data(&self) -> Option<QuicHandshakeData> {
        self.shared().core.lock().handshake_data()
    }
    pub(crate) fn export_keying_material(
        &self,
        out: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> quiche::Result<()> {
        self.shared()
            .core
            .lock()
            .export_keying_material(out, label, context)
    }
    pub(crate) fn stats(&self) -> QuicConnStats {
        self.shared().core.lock().stats()
    }
    pub fn rtt(&self) -> Duration {
        self.shared()
            .core
            .lock()
            .conn
            .path_stats()
            .find(|p| p.active)
            .map_or(Duration::ZERO, |p| p.rtt)
    }
    pub fn remote_address(&self) -> SocketAddr {
        self.shared().remote
    }

    pub(crate) fn enable_brutal(&self, bytes_per_sec: u64) -> quiche::Result<()> {
        let shared = self.shared();
        shared.core.lock().conn.enable_brutal(bytes_per_sec)?;
        // The switch invalidates the pacer's pending send deadline.
        shared.tx_wake.notify_one();
        Ok(())
    }

    pub(crate) fn ensure_recv_window_lower_bound(&self, conn_floor: u64, stream_floor: u64) {
        self.shared()
            .core
            .lock()
            .ensure_recv_window_lower_bound(conn_floor, stream_floor);
        self.shared().tx_wake.notify_one();
    }
    pub fn close(&self, code: u64, reason: &[u8]) {
        self.shared().close(code, reason);
    }
    pub fn close_reason(&self) -> Option<ConnectionError> {
        self.shared().core.lock().close_reason().cloned()
    }
    pub async fn closed(&self) -> ConnectionError {
        self.shared()
            .wait_for(
                |w| &mut w.close,
                |c| c.close_reason().cloned().map_or(Poll::Pending, Poll::Ready),
            )
            .await
    }
    pub async fn shutdown(&self, timeout: Duration) -> bool {
        self.close(0, b"shutdown");
        shutdown_driver(&self.0.task, timeout).await
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SendState {
    Open,
    Finished,
    Reset,
}

pub struct QuicSendStream {
    conn: QuicConnection,
    id: u64,
    state: SendState,
}

#[cfg(any(test, feature = "quic-test-support"))]
struct StopObserver(QuicConnection, u64);

#[cfg(any(test, feature = "quic-test-support"))]
impl Drop for StopObserver {
    fn drop(&mut self) {
        self.0
            .shared()
            .core
            .lock()
            .waiters
            .release_error_slot(self.1);
    }
}

impl QuicSendStream {
    #[cfg(any(test, feature = "quic-test-support"))]
    pub fn id(&self) -> u64 {
        self.id
    }
    #[cfg(any(test, feature = "quic-test-support"))]
    pub fn stopped(
        &self,
    ) -> impl Future<Output = Result<Option<u64>, ConnectionError>> + Send + 'static {
        let observer = StopObserver(self.conn.clone(), self.id);
        *self
            .conn
            .shared()
            .core
            .lock()
            .waiters
            .stop_observers
            .entry(self.id)
            .or_insert(1) += 1;
        async move {
            let StopObserver(conn, id) = &observer;
            let id = *id;
            loop {
                let shared = conn.shared();
                let mut n = std::pin::pin!(shared.protocol_progress.notified());
                n.as_mut().enable();
                {
                    let mut c = shared.core.lock();
                    if let Some(StreamError::Stopped(code)) = c.waiters.writer_error(id) {
                        return Ok(Some(*code));
                    }
                    if let Err(quiche::Error::StreamStopped(code)) = c.conn.stream_capacity(id) {
                        if let Some(slot) = c.waiters.send_errors.get_mut(&id) {
                            *slot = Some(StreamError::Stopped(code));
                        }
                        return Ok(Some(code));
                    }
                    if c.conn.stream_closed(id) {
                        return Ok(None);
                    }
                    if let Some(e) = c.close_reason() {
                        return Err(e.clone());
                    }
                }
                n.await;
            }
        }
    }
    pub(crate) fn poll_chunks(
        &mut self,
        cx: &mut Context<'_>,
        chunks: &mut [Bytes],
    ) -> Poll<Result<usize, StreamError>> {
        if self.state != SendState::Open {
            return Poll::Ready(Err(StreamError::Closed));
        }
        let shared = self.conn.shared();
        let mut core = shared.core.lock();
        match core.accept_chunks(self.id, chunks) {
            Poll::Ready(Ok(n)) => {
                drop(core);
                shared.tx_wake.notify_one();
                Poll::Ready(Ok(n))
            }
            Poll::Pending => {
                core.waiters.write.insert(self.id, cx.waker().clone());
                Poll::Pending
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }

    pub(crate) async fn write_chunk(&mut self, frame: Bytes) -> Result<(), StreamError> {
        let mut chunks = [frame];
        while !chunks[0].is_empty() {
            poll_fn(|cx| self.poll_chunks(cx, &mut chunks)).await?;
        }
        Ok(())
    }
    pub async fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        AsyncWriteExt::write_all(self, buf).await
    }
    fn end(&mut self, reset: Option<u64>) -> Result<(), StreamError> {
        if self.state == SendState::Reset || self.state == SendState::Finished && reset.is_none() {
            return Ok(());
        }
        let shared = self.conn.shared();
        let submit = reset.map(|_| shared.submit.lock());
        let mut core = shared.core.lock();
        if let Some(e) = core.waiters.writer_error(self.id) {
            return Err(e.clone());
        }
        if let Some(e) = core.close_reason() {
            return Err(e.clone().into());
        }
        match reset {
            Some(code) => core.reset_stream(self.id, code),
            None => core.finish_stream(self.id),
        }
        .map_err(|error| core.waiters.record_write_error(self.id, error))?;
        self.state = if reset.is_some() {
            SendState::Reset
        } else {
            SendState::Finished
        };
        core.waiters.write.remove(&self.id);
        drop(core);
        drop(submit);
        shared.tx_wake.notify_one();
        Ok(())
    }
    pub fn finish(&mut self) -> Result<(), StreamError> {
        self.end(None)
    }
    pub fn reset(&mut self, code: u64) -> Result<(), StreamError> {
        self.end(Some(code))
    }
}
impl Drop for QuicSendStream {
    fn drop(&mut self) {
        let _ = self.finish();
        let mut core = self.conn.shared().core.lock();
        core.waiters.write.remove(&self.id);
        core.waiters.release_error_slot(self.id);
    }
}
impl AsyncWrite for QuicSendStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.state != SendState::Open {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let shared = self.conn.shared();
        let mut core = shared.core.lock();
        let result = core.write_stream(self.id, buf);
        if result.is_pending() {
            core.waiters.write.insert(self.id, cx.waker().clone());
        }
        drop(core);
        if matches!(result, Poll::Ready(Ok(_))) {
            shared.tx_wake.notify_one();
        }
        result.map_err(io::Error::from)
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.finish().map_err(io::Error::from))
    }
}

pub struct QuicRecvStream {
    conn: QuicConnection,
    id: u64,
    done: bool,
}
impl QuicRecvStream {
    #[cfg(any(test, feature = "quic-test-support"))]
    pub fn id(&self) -> u64 {
        self.id
    }
    pub async fn read_to_end(&mut self, limit: usize) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        AsyncReadExt::read_to_end(&mut self.take(limit.saturating_add(1) as u64), &mut out).await?;
        if out.len() > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "QUIC stream exceeds receive limit",
            ));
        }
        Ok(out)
    }
    pub fn stop(&mut self, code: u64) -> Result<(), StreamError> {
        if self.done {
            return Ok(());
        }
        self.done = true;
        let shared = self.conn.shared();
        let mut c = shared.core.lock();
        c.waiters.read.remove(&self.id);
        let result = c.stop_sending(self.id, code);
        drop(c);
        shared.tx_wake.notify_one();
        result.map_err(StreamError::from_quiche)
    }
}
impl Drop for QuicRecvStream {
    fn drop(&mut self) {
        let _ = self.stop(0);
    }
}
impl AsyncRead for QuicRecvStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.done || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let shared = self.conn.shared();
        let mut core = shared.core.lock();
        let result = core.read_stream(self.id, buf.initialize_unfilled());
        if result.is_pending() {
            core.waiters.read.insert(self.id, cx.waker().clone());
        }
        drop(core);
        let (n, fin) = ready!(result).map_err(io::Error::from)?;
        buf.advance(n);
        shared.tx_wake.notify_one();
        self.done = fin;
        Poll::Ready(Ok(()))
    }
}
