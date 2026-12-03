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
    core::{QuicConnStats, Waiters, Written},
    driver::{Admission, Driver, Shared, shutdown_driver},
    error::{ConnectionError, QuicHandshakeData, SendDatagramError, StreamError},
    io::{DirectUdp, DriverIo, PacketTransportIo},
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
pub(crate) struct QuicConnection(Arc<ConnectionOwner>);

struct ConnectionCloseGuard(Option<QuicConnection>);
impl Drop for ConnectionCloseGuard {
    fn drop(&mut self) {
        if let Some(conn) = self.0.take() {
            conn.close(0, b"handshake cancelled");
        }
    }
}

impl QuicConnection {
    pub(super) fn shared(&self) -> &Shared {
        &self.0.shared
    }

    pub(crate) async fn connect_direct(
        socket: DirectUdp,
        remote: SocketAddr,
        config: Arc<QuicClientConfig>,
        admission: Option<SocketAdmission>,
        owner: Option<&Arc<TaskOwner>>,
    ) -> anyhow::Result<Self> {
        let lease = Admission::new(admission);
        Self::connect(
            Driver::new(DriverIo::Direct(socket), remote, config, lease)?,
            owner,
        )
        .await
    }

    pub(crate) async fn connect_packet_transport(
        transport: Arc<dyn PacketTransport>,
        remote: SocketAddr,
        config: Arc<QuicClientConfig>,
        metrics_enabled: bool,
        owner: Option<&Arc<TaskOwner>>,
    ) -> anyhow::Result<Self> {
        let io = PacketTransportIo::new(transport, remote, metrics_enabled)?;
        Self::connect(
            Driver::new(DriverIo::Packet(io), remote, config, Admission::default())?,
            owner,
        )
        .await
    }

    pub(super) async fn connect(
        driver: Driver,
        owner: Option<&Arc<TaskOwner>>,
    ) -> anyhow::Result<Self> {
        let shared = driver.shared();
        let task = driver.start(owner)?;
        let mut guard = ConnectionCloseGuard(Some(Self(Arc::new(ConnectionOwner {
            shared: shared.clone(),
            task,
        }))));
        shared.handshake().await?;
        Ok(guard.0.take().unwrap())
    }

    async fn stream(&self, bidi: bool, open: bool) -> Result<u64, ConnectionError> {
        poll_fn(|cx| {
            let mut c = self.shared().core.lock();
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
                return Poll::Ready(Ok(id));
            }
            let w = &mut c.waiters;
            Waiters::register(
                match (open, bidi) {
                    (true, true) => &mut w.open_bidi,
                    (true, false) => &mut w.open_uni,
                    (false, true) => &mut w.accept_bidi,
                    (false, false) => &mut w.accept_uni,
                },
                cx.waker(),
            );
            Poll::Pending
        })
        .await
    }

    fn send_half(&self, id: u64) -> QuicSendStream {
        QuicSendStream {
            conn: self.clone(),
            id,
            done: false,
        }
    }
    fn recv_half(&self, id: u64) -> QuicRecvStream {
        QuicRecvStream {
            conn: self.clone(),
            id,
            done: false,
        }
    }
    pub(crate) async fn open_bi(
        &self,
    ) -> Result<(QuicSendStream, QuicRecvStream), ConnectionError> {
        let id = self.stream(true, true).await?;
        Ok((self.send_half(id), self.recv_half(id)))
    }
    pub(crate) async fn open_uni(&self) -> Result<QuicSendStream, ConnectionError> {
        Ok(self.send_half(self.stream(false, true).await?))
    }
    pub(crate) async fn accept_bi(
        &self,
    ) -> Result<(QuicSendStream, QuicRecvStream), ConnectionError> {
        let id = self.stream(true, false).await?;
        Ok((self.send_half(id), self.recv_half(id)))
    }
    pub(crate) async fn accept_uni(&self) -> Result<QuicRecvStream, ConnectionError> {
        Ok(self.recv_half(self.stream(false, false).await?))
    }

    pub(crate) async fn send_datagram(&self, mut frame: Bytes) -> Result<(), SendDatagramError> {
        poll_fn(|cx| {
            let mut c = self.shared().core.lock();
            let result = c.send_datagram(&mut frame);
            if result.is_pending() {
                Waiters::register(&mut c.waiters.dgram_write, cx.waker());
            }
            drop(c);
            if matches!(result, Poll::Ready(Ok(()))) {
                self.shared().tx_wake.notify_one();
            }
            result
        })
        .await
    }
    pub(crate) async fn read_datagram(&self) -> Result<Bytes, ConnectionError> {
        poll_fn(|cx| {
            let mut c = self.shared().core.lock();
            let result = c.recv_datagram();
            if result.is_pending() {
                Waiters::register(&mut c.waiters.dgram_read, cx.waker());
            }
            result
        })
        .await
    }
    pub(crate) fn max_datagram_size(&self) -> Option<usize> {
        let c = self.shared().core.lock();
        if c.config.datagrams {
            c.conn.dgram_max_writable_len()
        } else {
            None
        }
    }
    pub(crate) fn handshake_data(&self) -> Option<QuicHandshakeData> {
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
    pub(crate) fn rtt(&self) -> Duration {
        self.shared()
            .core
            .lock()
            .conn
            .path_stats()
            .find(|p| p.active)
            .map_or(Duration::ZERO, |p| p.rtt)
    }
    pub(crate) fn remote_address(&self) -> SocketAddr {
        self.shared().remote
    }
    pub(crate) fn ensure_recv_window_lower_bound(&self, conn_floor: u64, stream_floor: u64) {
        self.shared()
            .core
            .lock()
            .ensure_recv_window_lower_bound(conn_floor, stream_floor);
        self.shared().tx_wake.notify_one();
    }
    pub(crate) fn close(&self, code: u64, reason: &[u8]) {
        self.shared().close(code, reason);
    }
    pub(crate) fn close_reason(&self) -> Option<ConnectionError> {
        self.shared().core.lock().close_reason().cloned()
    }
    pub(crate) async fn closed(&self) -> ConnectionError {
        poll_fn(|cx| {
            let mut c = self.shared().core.lock();
            if let Some(e) = c.close_reason() {
                return Poll::Ready(e.clone());
            }
            Waiters::register(&mut c.waiters.close, cx.waker());
            Poll::Pending
        })
        .await
    }
    pub(crate) async fn shutdown(&self, timeout: Duration) -> bool {
        self.close(0, b"shutdown");
        shutdown_driver(&self.0.task, timeout).await
    }
}

pub(crate) struct QuicSendStream {
    conn: QuicConnection,
    id: u64,
    done: bool,
}

impl QuicSendStream {
    pub(crate) fn poll_write_chunks(
        &mut self,
        cx: &mut Context<'_>,
        chunks: &mut [Bytes],
        unobserved_prefix: usize,
    ) -> Poll<Result<Written, StreamError>> {
        if self.done {
            return Poll::Ready(Err(StreamError::Closed));
        }
        let shared = self.conn.shared();
        let mut core = shared.core.lock();
        let result = core.write_stream_chunks(self.id, chunks, unobserved_prefix, true);
        if result.is_pending() {
            core.waiters.write.insert(self.id, cx.waker().clone());
        }
        drop(core);
        if matches!(result, Poll::Ready(Ok(_))) {
            shared.tx_wake.notify_one();
        }
        result
    }
    pub(crate) async fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        AsyncWriteExt::write_all(self, buf).await
    }
    fn end(&mut self, reset: Option<u64>) -> Result<(), StreamError> {
        if self.done {
            return Ok(());
        }
        self.done = true;
        let shared = self.conn.shared();
        let mut core = shared.core.lock();
        core.waiters.forget_writer(self.id);
        if let Some(e) = core.close_reason() {
            return Err(e.clone().into());
        }
        let result = match reset {
            Some(code) => core.reset_stream(self.id, code),
            None => core.finish_stream(self.id),
        };
        drop(core);
        shared.tx_wake.notify_one();
        result.map_err(StreamError::from_quiche)
    }
    pub(crate) fn finish(&mut self) -> Result<(), StreamError> {
        self.end(None)
    }
    pub(crate) fn reset(&mut self, code: u64) -> Result<(), StreamError> {
        self.end(Some(code))
    }
}
impl Drop for QuicSendStream {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}
impl AsyncWrite for QuicSendStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.done {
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
        result.map_err(io::Error::other)
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(self.finish().map_err(io::Error::other))
    }
}

pub(crate) struct QuicRecvStream {
    conn: QuicConnection,
    id: u64,
    done: bool,
}
impl QuicRecvStream {
    pub(crate) async fn read_to_end(&mut self, limit: usize) -> io::Result<Vec<u8>> {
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
    pub(crate) fn stop(&mut self, code: u64) -> Result<(), StreamError> {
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
        let (n, fin) = ready!(result).map_err(io::Error::other)?;
        buf.advance(n);
        shared.tx_wake.notify_one();
        self.done = fin;
        Poll::Ready(Ok(()))
    }
}
