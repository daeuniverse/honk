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
    core::{DatagramReader, QuicConnStats, WaitSignal},
    driver::{Admission, Driver, Shared, TxWake, shutdown_driver},
    error::{ConnectionError, QuicHandshakeData, SendDatagramError, StreamError},
    io::{DirectUdp, DriverIo, PacketTransportIo, UdpFilter},
};
use crate::{
    proxy::PacketTransport,
    quic::defrag::{DATAGRAM_BATCH_SIZE, DatagramPump},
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

// Own the pump before admission: even an unpolled task must close locally before disconnecting.
struct AsyncPump(QuicConnection, Box<dyn DatagramPump>);

impl Drop for AsyncPump {
    fn drop(&mut self) {
        let shared = self.0.shared();
        let mut core = shared.core.lock();
        core.reader = DatagramReader::Drained;
        if core.close_reason().is_none() {
            drop(core);
            shared.close(0, b"outbound runtime closed");
        }
    }
}

impl AsyncPump {
    async fn datagram_loop(mut self) {
        while self
            .0
            .shared()
            .wait_for(WaitSignal::DgramRead, |core| {
                core.recv_datagrams(self.1.batch(), DATAGRAM_BATCH_SIZE)
            })
            .await
            .is_ok()
        {
            self.1.dispatch_batch(0);
        }
    }
}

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
use crate::quic::{DatagramFrames, bridge::*};
impl<'a> crate::quic::QuicPathRef<'a> {
    #[cfg(feature = "quic-test-support")]
    pub fn hold_core(self) -> impl Drop + 'a {
        self.1.shared().core.lock()
    }

    #[cfg(feature = "quic-test-support")]
    pub fn has_clock(self) -> bool {
        self.1.shared().core.lock().clock.is_some()
    }
    #[cfg(feature = "quic-test-support")]
    pub async fn wait_closed(self) {
        self.1.closed().await;
    }
    pub(crate) fn poll_applications(
        self,
        (wake, mut local): Writer<'_>,
        session: u32,
        payloads: &[&[u8]],
        header: usize,
        application_max: usize,
        mut encode: impl FnMut(&[u8], usize) -> io::Result<DatagramFrames>,
    ) -> Poll<Result<usize, crate::proxy::BatchSendError>> {
        use crate::proxy::{BatchSendError, PacketRejection, submit_prefix};
        let shared = self.1.shared();
        // Route authority takes locks. Never carry that sample through a blocking core acquire.
        let epoch = local.as_ref().and_then(|s| s.3);
        let cancelled = || BatchSendError::Io(PacketRejection::Cancelled.into());
        if epoch.is_some_and(|check| !check()) {
            return Poll::Ready(Err(cancelled()));
        }
        let mut core = if epoch.is_some() {
            let Some(c) = shared.core.try_lock() else {
                wake.wake_by_ref();
                return Poll::Pending;
            };
            c
        } else {
            shared.core.lock()
        };
        let error = |e| BatchSendError::Io(io::Error::other(e));
        let result = (|| {
            if let Some((_, tx, ..)) = &mut local {
                tx.closed = core.close_reason().is_some();
            }
            let max = ready!(core.datagram_limit()).map_err(error)?;
            let mut head = true;
            submit_prefix(payloads, |data| {
                if data.len() > application_max {
                    return Poll::Ready(Err(BatchSendError::Io(
                        PacketRejection::InvalidSize.into(),
                    )));
                }
                if (!head || local.is_none()) && header + data.len() > max {
                    return Poll::Ready(Err(BatchSendError::Fragmented));
                }
                head = false;
                if core.conn.is_dgram_send_queue_full() {
                    return Poll::Pending;
                }
                let Some((rx, tx, live, _)) = local.as_mut() else {
                    return core
                        .send_datagram(&mut encode(data, max)?.as_mut_slice()[0])
                        .map_err(error);
                };
                if tx.frames.is_none() {
                    tx.frames = Some(rx.encode(data.len(), header, max, || encode(data, max))?);
                }
                let frames = tx.frames.as_mut().unwrap().as_mut_slice();
                if !live() {
                    return Poll::Ready(Err(cancelled()));
                }
                let tail = &mut frames[tx.cursor..];
                let mut bytes = tx.work.1;
                let fits = |frame: &&Bytes| {
                    bytes += frame.len();
                    bytes <= tx.limit.1
                };
                let room = tx.limit.0 - tx.work.0;
                let cap = tail.iter().take(room).take_while(fits).count();
                if cap == 0 {
                    return Poll::Pending;
                }
                let n =
                    ready!(core.poll_send_batch(&mut tail[..cap], &mut tx.work)).map_err(error)?;
                tx.cursor += n;
                tx.dirty = true;
                if tx.cursor != frames.len() {
                    return Poll::Pending;
                }
                tx.frames = None;
                tx.cursor = 0;
                Poll::Ready(Ok(()))
            })
        })();
        let retry = result.is_pending()
            && local.as_ref().is_some_and(|s| s.1.frames.is_some())
            && !core.conn.is_dgram_send_queue_full();
        let old = (result.is_pending() && !retry)
            .then(|| core.waiters.datagram_sessions.insert(session, wake.clone()));
        drop(core);
        drop(old);
        if retry {
            wake.wake_by_ref()
        }
        if local.is_none() && matches!(result, Poll::Ready(Ok(_))) {
            shared.wake_tx();
        }
        result.map_err(|e| match e {
            BatchSendError::Io(e) => BatchSendError::Io(self.0.carrier_fault.classify_io_error(e)),
            e => e,
        })
    }
}
impl QuicConnection {
    pub(crate) fn rx_seq(&self) -> u64 {
        let c = self.shared().core.lock();
        c.clock.as_ref().map_or(0, |clock| clock.snapshot())
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn reactor_wake(&self) -> Option<Arc<honk_io::reactor::ReactorWake>> {
        match &self.shared().tx_wake {
            TxWake::Reactor(w) => Some(w.clone()),
            _ => None,
        }
    }
    pub(crate) fn binding_clock(&self, b: &LocalBudget) -> Option<Arc<BindingClock>> {
        let mut c = self.shared().core.lock();
        if !matches!(c.reader, DatagramReader::Direct(_)) || c.close_reason().is_some() {
            return None;
        }
        if c.clock.is_none() {
            let credit =
                honk_quota::reserve_with_cap(&b.0, b.1.as_ref(), size_of::<BindingClock>() + 16)?;
            c.clock = Some(Arc::new(BindingClock {
                seq: Default::default(),
                _credit: credit,
            }));
        }
        c.clock.clone()
    }
    pub(crate) fn abandon_clock(&self, clock: Arc<BindingClock>) {
        let mut c = self.shared().core.lock();
        // Serialize failed probes through the final drop. Never detach a published sequence.
        if Arc::strong_count(&clock) == 2 && clock.snapshot() == 0 {
            c.clock = None;
        }
        drop(clock);
    }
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
        self.shared()
            .core
            .lock()
            .waiters
            .waiting(WaitSignal::OpenBidi)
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
        let signal = match (open, bidi) {
            (true, true) => WaitSignal::OpenBidi,
            (true, false) => WaitSignal::OpenUni,
            (false, true) => WaitSignal::AcceptBidi,
            (false, false) => WaitSignal::AcceptUni,
        };
        self.shared()
            .wait_for(signal, |c| {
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
            })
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
            shared.wake_tx();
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
            .wait_for(WaitSignal::DgramWrite, |core| {
                core.poll_send_batch(frames, &mut (0, 0))
            })
            .await?;
        shared.wake_tx();
        Ok(n)
    }

    pub(crate) fn forget_datagram_writer(&self, session: u32) {
        let shared = self.shared();
        let old = shared
            .core
            .lock()
            .waiters
            .datagram_sessions
            .remove(&session);
        drop(old);
    }

    #[cfg(test)]
    pub(crate) fn assert_datagram_reader(&self, direct: bool) {
        let c = self.shared().core.lock();
        assert_eq!(c.waiters.datagram_tasks, usize::from(!direct));
        assert_eq!(matches!(c.reader, DatagramReader::Direct(_)), direct);
    }

    #[cfg(all(test, any(target_os = "linux", target_os = "android")))]
    pub(super) fn abort_driver(&self) {
        self.0.task.abort();
    }

    pub(in crate::quic) fn install_datagram_pump(&self, mut pump: Box<dyn DatagramPump>) {
        let shared = self.shared();
        let mut core = shared.core.lock();
        if !matches!(core.reader, DatagramReader::Vacant) {
            drop(core);
            // A rejected reader may share the owner's live session table.
            pump.disarm();
            return;
        }
        if core.close_reason().is_some() {
            core.reader = DatagramReader::Drained;
            drop(core);
            return shared.drain_terminal(pump.as_mut(), 0);
        }
        if matches!(shared.tx_wake, TxWake::Async(_)) {
            core.reader = DatagramReader::Async;
            #[cfg(test)]
            {
                core.waiters.datagram_tasks += 1;
            }
            drop(core);
            let reader = AsyncPump(self.clone(), pump);
            let _ = crate::runtime::spawn_owned(reader.datagram_loop());
        } else {
            core.reader = DatagramReader::Direct(Some(pump));
            drop(core);
            shared.wake_tx();
        }
    }

    pub async fn read_datagram(&self) -> Result<Bytes, ConnectionError> {
        self.shared()
            .wait_for(WaitSignal::DgramRead, |c| {
                c.claim_raw()?;
                c.recv_datagram()
            })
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
            .wait_for(WaitSignal::DgramRead, |c| {
                c.claim_raw()?;
                c.recv_datagrams(out, limit)
            })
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
        shared.wake_tx();
        Ok(())
    }

    pub(crate) fn ensure_recv_window_lower_bound(&self, conn_floor: u64, stream_floor: u64) {
        self.shared()
            .core
            .lock()
            .ensure_recv_window_lower_bound(conn_floor, stream_floor);
        self.shared().wake_tx();
    }
    pub fn close(&self, code: u64, reason: &[u8]) {
        self.shared().close(code, reason);
    }
    pub fn close_reason(&self) -> Option<ConnectionError> {
        self.shared().core.lock().close_reason().cloned()
    }
    pub async fn closed(&self) -> ConnectionError {
        self.shared()
            .wait_for(WaitSignal::Close, |c| {
                // The reason is already available for admission and typed receive errors,
                // but a peer close must not overtake the last batch in the reactor.
                if matches!(c.reader, DatagramReader::Direct(_)) {
                    return Poll::Pending;
                }
                c.close_reason().cloned().map_or(Poll::Pending, Poll::Ready)
            })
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
                shared.wake_tx();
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
    fn poll_write_inner(
        &mut self,
        cx: &mut Context<'_>,
        buf: &[u8],
        fin: bool,
    ) -> Poll<io::Result<usize>> {
        if self.state != SendState::Open {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let shared = self.conn.shared();
        let mut core = shared.core.lock();
        let result = core.write_stream(self.id, buf, fin);
        match &result {
            Poll::Ready(Ok(n)) if fin && *n == buf.len() => {
                self.state = SendState::Finished;
                core.waiters.write.remove(&self.id);
            }
            Poll::Pending => {
                core.waiters.write.insert(self.id, cx.waker().clone());
            }
            _ => {}
        }
        drop(core);
        if matches!(result, Poll::Ready(Ok(_))) {
            shared.wake_tx();
        }
        result.map_err(io::Error::from)
    }
    pub(crate) async fn write_fin(&mut self, buf: &[u8]) -> io::Result<usize> {
        poll_fn(|cx| self.poll_write_inner(cx, buf, true)).await
    }
    pub async fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        AsyncWriteExt::write_all(self, buf).await
    }
    pub(crate) async fn write_all_fin(&mut self, mut buf: &[u8]) -> io::Result<()> {
        loop {
            let n = self.write_fin(buf).await?;
            buf = &buf[n..];
            if buf.is_empty() {
                return Ok(());
            }
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
        }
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
        shared.wake_tx();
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
        self.get_mut().poll_write_inner(cx, buf, false)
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
        shared.wake_tx();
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
        shared.wake_tx();
        self.done = fin;
        Poll::Ready(Ok(()))
    }
}
