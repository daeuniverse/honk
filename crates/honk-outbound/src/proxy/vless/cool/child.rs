use super::codec::{end_frame, keep_tcp_frame, new_tcp_frame, udp_frame};
use super::{
    Arc, AsyncRead, AsyncReadWrite, AsyncWrite, AtomicBool, Buf, CarrierWriter,
    ChildCancellationGuard, ChildSink, Context, Datagram, Failure, Future, MAX_TCP_CHUNK,
    ManagedSession, Mutex, OpenError, Ordering, PacketTransport, Pin, Poll, QueuedPayload, ReadBuf,
    SessionPermit, SocketAddr, TCP_QUEUE_CAPACITY, UDP_QUEUE_CAPACITY, UdpDestination,
    VlessCoolSession, WriterCommand, connect, io, mpsc,
};
use crate::proxy::{PacketSend, PacketSlots, RecvUdpFuture, SendUdpFuture};

pub(super) type IoFuture = Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;
pub(super) type ReserveFuture = Pin<
    Box<
        dyn Future<Output = Result<mpsc::OwnedPermit<WriterCommand>, mpsc::error::SendError<()>>>
            + Send,
    >,
>;

pub(super) enum StreamOperation {
    Reserve(ReserveFuture),
    Flush(IoFuture),
    Shutdown(IoFuture),
}

pub(crate) struct VlessCoolStream {
    session: Arc<VlessCoolSession>,
    id: u16,
    writer: CarrierWriter,
    rx: mpsc::Receiver<QueuedPayload>,
    current: Option<QueuedPayload>,
    failure: Arc<Mutex<Option<Failure>>>,
    ended: Arc<AtomicBool>,
    pub(super) operation: Option<StreamOperation>,
    closed: bool,
    _permit: SessionPermit<VlessCoolSession>,
}

impl std::fmt::Debug for VlessCoolStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VlessCoolStream")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl VlessCoolStream {
    fn poll_operation(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(operation) = self.operation.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        let result = match operation {
            StreamOperation::Reserve(_) => unreachable!("write reserves are polled by poll_write"),
            StreamOperation::Flush(future) | StreamOperation::Shutdown(future) => {
                match future.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(result) => result,
                }
            }
        };
        self.operation = None;
        Poll::Ready(result)
    }
    fn terminal_error(&self) -> Option<io::Error> {
        let failure = self.failure.lock();
        failure
            .as_ref()
            .or_else(|| self.writer.failure.get())
            .map(Failure::io)
    }
}

impl AsyncRead for VlessCoolStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if output.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if self.current.is_some() {
            let empty = {
                let current = self.current.as_mut().expect("current payload exists");
                let count = output.remaining().min(current.payload.len());
                output.put_slice(&current.payload[..count]);
                current.payload.advance(count);
                current.payload.is_empty()
            };
            if empty {
                self.current = None;
            }
            return Poll::Ready(Ok(()));
        }
        match self.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(data)) => {
                self.current = Some(data);
                self.poll_read(cx, output)
            }
            Poll::Ready(None) => self.failure.lock().as_ref().map_or_else(
                || Poll::Ready(Ok(())),
                |failure| Poll::Ready(Err(failure.io())),
            ),
        }
    }
}

impl AsyncWrite for VlessCoolStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.closed || self.ended.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let shutdown_pending = matches!(self.operation, Some(StreamOperation::Shutdown(_)));
        if self.operation.is_none() {
            if let Some(error) = self.terminal_error() {
                return Poll::Ready(Err(error));
            }
            self.operation = Some(StreamOperation::Reserve(Box::pin(
                self.writer.tx.clone().reserve_owned(),
            )));
        }
        if let Some(StreamOperation::Reserve(reserve)) = self.operation.as_mut() {
            let permit = match reserve.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(permit)) => permit,
                Poll::Ready(Err(_)) => {
                    self.operation = None;
                    return Poll::Ready(Err(self.terminal_error().unwrap_or_else(|| {
                        io::Error::new(io::ErrorKind::BrokenPipe, "Mux.Cool carrier writer closed")
                    })));
                }
            };
            self.operation = None;
            if self.closed || self.ended.load(Ordering::Acquire) {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            if let Some(error) = self.terminal_error() {
                return Poll::Ready(Err(error));
            }
            let length = data.len().min(MAX_TCP_CHUNK);
            let frame = match keep_tcp_frame(self.id, &data[..length]) {
                Ok(frame) => frame,
                Err(error) => return Poll::Ready(Err(error)),
            };
            let _sender = permit.send(WriterCommand {
                frame,
                flush: false,
                done: None,
            });
            return Poll::Ready(Ok(length));
        }
        match self.poll_operation(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) if shutdown_pending => {
                self.closed = true;
                Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
            }
            Poll::Ready(Ok(())) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if matches!(self.operation, Some(StreamOperation::Reserve(_))) {
            self.operation = None;
        }
        if self.operation.is_none() {
            if self.ended.load(Ordering::Acquire) {
                return Poll::Ready(Ok(()));
            }
            if let Some(error) = self.terminal_error() {
                return Poll::Ready(Err(error));
            }
            let writer = self.writer.clone();
            self.operation = Some(StreamOperation::Flush(Box::pin(async move {
                writer.flush().await
            })));
        }
        let shutdown_pending = matches!(self.operation, Some(StreamOperation::Shutdown(_)));
        match self.poll_operation(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                if shutdown_pending {
                    self.closed = true;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.closed || self.ended.load(Ordering::Acquire) {
            self.operation = None;
            self.closed = true;
            return Poll::Ready(Ok(()));
        }
        if matches!(self.operation, Some(StreamOperation::Reserve(_))) {
            self.operation = None;
        }
        loop {
            if self.operation.is_none() {
                let writer = self.writer.clone();
                let session = Arc::clone(&self.session);
                let id = self.id;
                self.operation = Some(StreamOperation::Shutdown(Box::pin(async move {
                    let result = writer
                        .send(end_frame(id), true)
                        .await
                        .map_err(|error| error.failure.io());
                    session.remove_child(id);
                    result
                })));
            }
            let shutdown_pending = matches!(self.operation, Some(StreamOperation::Shutdown(_)));
            match self.poll_operation(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(())) if !shutdown_pending => continue,
                Poll::Ready(Ok(())) => {
                    self.closed = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(error)) => {
                    self.closed = true;
                    return Poll::Ready(Err(error));
                }
            }
        }
    }
}

impl Drop for VlessCoolStream {
    fn drop(&mut self) {
        self.session.remove_child(self.id);
        if !self.closed && !self.ended.load(Ordering::Acquire) && self.failure.lock().is_none() {
            let _ = self.session.schedule_end(self.id);
        }
    }
}

pub(super) async fn open_tcp(
    session: Arc<VlessCoolSession>,
    permit: SessionPermit<VlessCoolSession>,
    target: SocketAddr,
    target_domain: Option<&str>,
) -> Result<VlessCoolStream, OpenError> {
    let frame = new_tcp_frame(1, target, target_domain)
        .map_err(|error| OpenError::Refused(anyhow::Error::new(error)))?;
    let id = session.allocate_id()?;
    let frame = if id == 1 {
        frame
    } else {
        new_tcp_frame(id, target, target_domain)
            .map_err(|error| OpenError::Refused(anyhow::Error::new(error)))?
    };
    let (tx, rx) = mpsc::channel(TCP_QUEUE_CAPACITY);
    let failure = Arc::new(Mutex::new(None));
    let ended = Arc::new(AtomicBool::new(false));
    session
        .insert_child(
            id,
            ChildSink::Tcp {
                tx,
                failure: Arc::clone(&failure),
                ended: Arc::clone(&ended),
            },
        )
        .map_err(|error| OpenError::Session(anyhow::Error::new(error)))?;
    let mut cancellation = ChildCancellationGuard::new(&session, id);
    if let Err(error) = session.writer.send(frame, true).await {
        session.fail_child(id, error.failure.clone());
        cancellation.disarm();
        return Err(if error.committed {
            OpenError::Refused(anyhow::Error::new(error.failure.io()))
        } else {
            OpenError::Session(anyhow::Error::new(error.failure.io()))
        });
    }
    if let Some(observer) = crate::runtime::flow_observation::current() {
        observer.milestone_once(crate::runtime::flow_observation::Milestone::TargetRequestSent);
    }
    cancellation.disarm();
    Ok(VlessCoolStream {
        writer: session.writer.clone(),
        session,
        id,
        rx,
        current: None,
        failure,
        ended,
        operation: None,
        closed: false,
        _permit: permit,
    })
}

pub(super) struct UdpWriteState {
    started: bool,
    poisoned: bool,
}
/// Cancellation before queue admission is invisible and retryable; after
/// admission the wire result is ambiguous, so the logical child is poisoned.
struct UdpSendCancellationGuard<'a> {
    session: &'a Arc<VlessCoolSession>,
    id: u16,
    state: &'a mut UdpWriteState,
    admitted: &'a AtomicBool,
    first: bool,
    armed: bool,
}

impl<'a> UdpSendCancellationGuard<'a> {
    fn new(
        session: &'a Arc<VlessCoolSession>,
        id: u16,
        state: &'a mut UdpWriteState,
        admitted: &'a AtomicBool,
        first: bool,
    ) -> Self {
        state.started = true;
        state.poisoned = true;
        Self {
            session,
            id,
            state,
            admitted,
            first,
            armed: true,
        }
    }

    fn complete(mut self) {
        self.state.poisoned = false;
        self.armed = false;
    }
}

impl Drop for UdpSendCancellationGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        if self.admitted.load(Ordering::Acquire) {
            let failure = self
                .session
                .writer
                .failure
                .get()
                .cloned()
                .unwrap_or_else(Failure::source_post_admission_cancel);
            self.session.fail_child(self.id, failure);
            let _ = self.session.schedule_end(self.id);
            return;
        }
        self.state.poisoned = false;
        if self.first {
            self.state.started = false;
        }
    }
}

struct UdpReadState {
    rx: mpsc::Receiver<Datagram>,
    pending: Option<Datagram>,
}

impl UdpReadState {
    fn take(&mut self, buf: &mut [u8]) -> io::Result<Option<(usize, SocketAddr)>> {
        let Some(packet) = self.pending.take().or_else(|| self.rx.try_recv().ok()) else {
            return Ok(None);
        };
        let n = packet.payload.len();
        let Some(out) = buf.get_mut(..n) else {
            self.pending = Some(packet);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "XUDP datagram exceeds receive buffer",
            ));
        };
        out.copy_from_slice(&packet.payload);
        Ok(Some((n, packet.peer)))
    }
}

/// One concrete XUDP logical child with a single receive owner and serialized sends.
pub struct VlessXudpTransport {
    pub(super) session: Arc<VlessCoolSession>,
    pub(super) id: u16,
    writer: CarrierWriter,
    pub(super) write: tokio::sync::Mutex<UdpWriteState>,
    read: tokio::sync::Mutex<UdpReadState>,
    failure: Arc<Mutex<Option<Failure>>>,
    ended: Arc<AtomicBool>,
    target: SocketAddr,
    target_domain: Option<Arc<str>>,
    reply_ports: AtomicBool,
    destination: Arc<Mutex<Option<UdpDestination>>>,
    global_id: [u8; 8],
    _permit: SessionPermit<VlessCoolSession>,
}

impl std::fmt::Debug for VlessXudpTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VlessXudpTransport")
            .field("id", &self.id)
            .field("target", &self.target)
            .finish_non_exhaustive()
    }
}

impl VlessXudpTransport {
    /// Whether a serialized source sender may retry after an interrupted send.
    fn usable(&self, state: &UdpWriteState) -> bool {
        !state.poisoned && self.failure.lock().is_none() && !self.ended.load(Ordering::Acquire)
    }

    pub async fn source_send_usable(&self) -> bool {
        self.usable(&*self.write.lock().await)
    }

    /// Send to a view's actual target. The first queue-admitted datagram binds
    /// metadata-less replies; a cancelled pre-admission attempt binds nothing.
    /// The optional marker becomes true only when the carrier writer owns the command.
    pub async fn send_to(
        &self,
        target: SocketAddr,
        target_domain: Option<&str>,
        payload: &[u8],
        admission: Option<&AtomicBool>,
    ) -> io::Result<()> {
        let mut state = self.write.lock().await;
        if let Some(failure) = self.failure.lock().as_ref() {
            return Err(failure.io());
        }
        if self.ended.load(Ordering::Acquire) {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if state.poisoned {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "XUDP transport is closed after an interrupted send",
            ));
        }
        let first = !state.started;
        let frame = udp_frame(
            self.id,
            first,
            target,
            target_domain,
            self.global_id,
            payload,
        )?;
        let local_admitted = AtomicBool::new(false);
        let admitted = admission.unwrap_or(&local_admitted);
        let cancellation =
            UdpSendCancellationGuard::new(&self.session, self.id, &mut state, admitted, first);
        let result = self
            .writer
            .send_with_admission(frame, true, admitted, || {
                if first {
                    *self.destination.lock() = Some(UdpDestination {
                        peer: target,
                        target_domain: target_domain.map(Arc::<str>::from),
                        hopping: self.reply_ports.load(Ordering::Relaxed),
                    });
                }
            })
            .await;
        match result {
            Ok(()) => {
                cancellation.complete();
                if let Some(observer) = crate::runtime::flow_observation::current() {
                    observer.milestone_once(
                        crate::runtime::flow_observation::Milestone::TargetRequestSent,
                    );
                }
                Ok(())
            }
            Err(error) => {
                let error = error.failure.io();
                drop(cancellation);
                Err(error)
            }
        }
    }

    /// Check selection authority until the writer owns the command, then
    /// await that command's acknowledgement. A supplied marker starts false
    /// and belongs to this send alone.
    pub async fn send_to_checked(
        &self,
        target: SocketAddr,
        target_domain: Option<&str>,
        payload: &[u8],
        admitted: Option<&AtomicBool>,
        current: &(dyn Fn() -> bool + Send + Sync),
    ) -> io::Result<()> {
        let local_admitted = AtomicBool::new(false);
        let admitted = admitted.unwrap_or(&local_admitted);
        let mut send = std::pin::pin!(self.send_to(target, target_domain, payload, Some(admitted)));
        std::future::poll_fn(|cx| {
            if !admitted.load(Ordering::Acquire) && !current() {
                return Poll::Ready(Err(crate::proxy::PacketRejection::Cancelled.into()));
            }
            send.as_mut().poll(cx)
        })
        .await
    }
}

impl Drop for VlessXudpTransport {
    fn drop(&mut self) {
        self.session.remove_child(self.id);
        let Ok(state) = self.write.try_lock() else {
            return;
        };
        if state.started
            && !state.poisoned
            && !self.ended.load(Ordering::Acquire)
            && self.failure.lock().is_none()
        {
            let _ = self.session.schedule_end(self.id);
        }
    }
}

impl crate::proxy::MultiTargetTransport for VlessXudpTransport {
    fn enable_dialed_domain_reply_ports(&self) {
        self.reply_ports.store(true, Ordering::Relaxed);
    }

    fn rejects_empty_first_datagram(&self) -> bool {
        true
    }
    fn is_interruption(&self, error: &std::io::Error) -> bool {
        super::is_vless_source_post_admission_cancel(error)
    }
    fn reuse_attachment(&self) -> Option<Option<std::net::SocketAddr>> {
        None
    }
    fn send_usable(&self) -> crate::proxy::SourceSendReadiness<'_> {
        match self.write.try_lock() {
            Ok(state) => {
                futures_util::future::Either::Left(std::future::ready(self.usable(&state)))
            }
            Err(_) => futures_util::future::Either::Right(crate::proxy::PacketOperation::new(
                self.source_send_usable(),
            )),
        }
    }
}

impl PacketTransport for VlessXudpTransport {
    fn multi_target(&self) -> Option<&dyn crate::proxy::MultiTargetTransport> {
        Some(self)
    }
    fn max_payload_size(&self) -> u16 {
        if self.id == 0 {
            super::MAX_SINGLE_XUDP_PACKET_SIZE as u16
        } else {
            super::MAX_MUX_XUDP_PACKET_SIZE as u16
        }
    }

    fn relay_addr(&self) -> SocketAddr {
        self.target
    }
    fn allows_full_cone_replies(&self) -> bool {
        true
    }

    fn start_send<'a>(&'a self, send: PacketSend<'a>) -> SendUdpFuture<'a> {
        if send.current.is_some() && send.destination.is_none() {
            return SendUdpFuture::Rejected(crate::proxy::PacketRejection::Policy);
        }
        let (target, domain) = send.target(self.target, self.target_domain.as_deref());
        match send.current {
            Some(current) => SendUdpFuture::stateful(self.send_to_checked(
                target,
                domain,
                send.data,
                send.admitted,
                current,
            )),
            None => SendUdpFuture::stateful(self.send_to(target, domain, send.data, send.admitted)),
        }
    }

    fn receive<'a>(&'a self, mut slots: PacketSlots<'a>) -> RecvUdpFuture<'a> {
        RecvUdpFuture::new(async move {
            let mut reader = self.read.lock().await;
            if reader.pending.is_none() {
                reader.pending = Some(
                    std::future::poll_fn(|cx| reader.rx.poll_recv(cx))
                        .await
                        .ok_or_else(|| {
                            self.failure.lock().as_ref().map_or_else(
                                || {
                                    io::Error::new(
                                        io::ErrorKind::ConnectionAborted,
                                        "XUDP logical connection closed",
                                    )
                                },
                                Failure::io,
                            )
                        })?,
                );
            }
            let first = reader.take(slots.first()?)?.expect("pending XUDP packet");
            Ok(slots.tail(first, |out| reader.take(out)))
        })
    }

    fn receive_backlog(&self) -> bool {
        self.read
            .try_lock()
            .is_ok_and(|r| r.pending.is_some() || !r.rx.is_empty())
    }
}

async fn open_udp_with_id(
    session: Arc<VlessCoolSession>,
    permit: SessionPermit<VlessCoolSession>,
    id: u16,
    target: SocketAddr,
    target_domain: Option<&str>,
    global_id: [u8; 8],
) -> Result<Arc<VlessXudpTransport>, OpenError> {
    if global_id == [0; 8] && target_domain.is_some_and(|domain| domain.len() > u8::MAX as usize) {
        return Err(OpenError::Refused(anyhow::Error::new(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Mux.Cool target domain exceeds 255 bytes",
        ))));
    }
    let target_domain = target_domain.map(Arc::<str>::from);
    let (tx, rx) = mpsc::channel(UDP_QUEUE_CAPACITY);
    let failure = Arc::new(Mutex::new(None));
    let ended = Arc::new(AtomicBool::new(false));
    let destination = Arc::new(Mutex::new(None));
    session
        .insert_child(
            id,
            ChildSink::Udp {
                tx,
                failure: Arc::clone(&failure),
                ended: Arc::clone(&ended),
                destination: Arc::clone(&destination),
            },
        )
        .map_err(|error| OpenError::Session(anyhow::Error::new(error)))?;
    Ok(Arc::new(VlessXudpTransport {
        writer: session.writer.clone(),
        session,
        id,
        write: tokio::sync::Mutex::new(UdpWriteState {
            started: false,
            poisoned: false,
        }),
        read: tokio::sync::Mutex::new(UdpReadState { rx, pending: None }),
        failure,
        ended,
        target,
        target_domain,
        reply_ports: AtomicBool::new(false),
        destination,
        global_id,
        _permit: permit,
    }))
}

pub(crate) async fn open_xudp(
    session: Arc<VlessCoolSession>,
    permit: SessionPermit<VlessCoolSession>,
    target: SocketAddr,
    target_domain: Option<&str>,
    global_id: [u8; 8],
) -> Result<Arc<VlessXudpTransport>, OpenError> {
    let id = session.allocate_id()?;
    open_udp_with_id(session, permit, id, target, target_domain, global_id).await
}

pub(crate) async fn connect_single_xudp(
    stream: Box<dyn AsyncReadWrite>,
    target: SocketAddr,
    target_domain: Option<&str>,
    global_id: [u8; 8],
) -> anyhow::Result<Arc<VlessXudpTransport>> {
    let session = connect(stream, 1);
    let permit = session
        .try_reserve()
        .ok_or_else(|| anyhow::anyhow!("Single XUDP carrier has no capacity"))?;
    open_udp_with_id(session, permit, 0, target, target_domain, global_id)
        .await
        .map_err(|error| match error {
            OpenError::Session(error) | OpenError::Refused(error) | OpenError::Draining(error) => {
                error
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::{PacketRejection, io_packet_rejection};
    use std::task::Waker;

    #[tokio::test]
    async fn checked_xudp_waits_for_ack_only_after_queue_admission() {
        for driver_marker in [false, true] {
            let (stream, _peer) = tokio::io::duplex(1);
            let session = connect(Box::new(stream), 1);
            let target = "127.0.0.1:5353".parse().unwrap();
            let mut udp = open_xudp(
                Arc::clone(&session),
                session.try_reserve().unwrap(),
                target,
                None,
                [0; 8],
            )
            .await
            .unwrap_or_else(|_| panic!("XUDP child must open"));
            // Intercept queue admission without a driver or a wire writer.
            let (tx, mut rx) = mpsc::channel(1);
            Arc::get_mut(&mut udp).unwrap().writer.tx = tx;
            let blocker = udp.writer.tx.try_reserve().unwrap();
            let admitted = AtomicBool::new(false);
            let admission = driver_marker.then_some(&admitted);
            let allowed = AtomicBool::new(true);
            let current = || allowed.load(Ordering::Acquire);
            let mut cx = Context::from_waker(Waker::noop());
            {
                let mut send = std::pin::pin!(udp.send_to_checked(
                    target,
                    None,
                    b"withdrawn",
                    admission,
                    &current,
                ));
                assert!(send.as_mut().poll(&mut cx).is_pending());
                assert!(udp.write.try_lock().is_err());
                allowed.store(false, Ordering::Release);
                drop(blocker);
                let Poll::Ready(result) = send.as_mut().poll(&mut cx) else {
                    panic!("withdrawal must settle the pending reservation");
                };
                assert_eq!(
                    io_packet_rejection(&result.unwrap_err()),
                    Some(PacketRejection::Cancelled)
                );
            }
            assert!(!admitted.load(Ordering::Acquire));
            assert!(matches!(
                rx.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ));
            assert!(udp.destination.lock().is_none());
            assert!(udp.source_send_usable().await);

            let other = "127.0.0.1:5354".parse().unwrap();
            allowed.store(true, Ordering::Release);
            let mut send =
                std::pin::pin!(udp.send_to_checked(other, None, b"admitted", admission, &current,));
            assert!(send.as_mut().poll(&mut cx).is_pending());
            assert_eq!(admitted.load(Ordering::Acquire), driver_marker);
            allowed.store(false, Ordering::Release);
            assert!(send.as_mut().poll(&mut cx).is_pending());

            let command = rx.try_recv().unwrap();
            assert!(command.flush);
            assert_eq!(
                command.frame,
                udp_frame(udp.id, true, other, None, [0; 8], b"admitted").unwrap()
            );
            command.done.unwrap().send(Ok(())).unwrap();
            assert!(matches!(send.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
            assert!(matches!(
                rx.try_recv(),
                Err(mpsc::error::TryRecvError::Empty)
            ));
            assert!(udp.source_send_usable().await);
            session.close();
        }
    }
}
