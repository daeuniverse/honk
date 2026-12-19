use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};

use bytes::{Buf, Bytes, BytesMut};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use crate::proxy::{AsyncReadWrite, MuxSession, PacketTransport};
use crate::session::{
    ManagedSession, OpenError, SessionPermit, SessionPool, SessionPoolConfig, SessionState,
};

mod child;
mod codec;
mod queue;
use queue::UdpQueue;

#[cfg(test)]
use child::StreamOperation;
pub use child::VlessXudpTransport;
pub(crate) use child::connect_single_xudp;
pub(crate) use child::open_xudp;
use child::{VlessCoolStream, open_tcp};
use codec::{
    IncomingFrame, OPTION_ERROR, STATUS_END, STATUS_KEEP, STATUS_KEEPALIVE, STATUS_NEW, end_frame,
    parse_keep_peer,
};
#[cfg(test)]
use codec::{NETWORK_UDP, OPTION_DATA, base_metadata, encode_address, metadata_frame, udp_frame};

pub(crate) const VLESS_MUX_COMMAND: u8 = 0x03;
pub(crate) const MAX_STREAMS_PER_SESSION: usize = 128;
pub(crate) const MAX_SINGLE_XUDP_PACKET_SIZE: usize = 7526;
pub(crate) const MAX_MUX_XUDP_PACKET_SIZE: usize = 8 * 1024;

const MAX_TCP_CHUNK: usize = 8 * 1024;
const MAX_METADATA: usize = 512;
const WRITER_QUEUE_CAPACITY: usize = 64;
const TCP_QUEUE_CAPACITY: usize = 1024;
const UDP_QUEUE_CAPACITY: usize = 256;
const WRITER_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const RECEIVE_BYTE_BUDGET: usize = 8 * 1024 * 1024;
const UDP_RECEIVE_BYTE_BUDGET: usize = RECEIVE_BYTE_BUDGET / 4;
// A line-rate burst can fill the budget before its reader task is first scheduled.
const RECEIVE_BACKPRESSURE_WAIT: std::time::Duration = std::time::Duration::from_millis(100);
const READER_YIELD_INTERVAL: usize = 16;

enum Dispatch {
    Ordinary,
    Xudp { id: u16, len: usize },
    QueueFilled,
}

pub(crate) type VlessCoolPool = SessionPool<VlessCoolSession>;

pub(crate) fn session_pool_config(max_streams_per_session: usize) -> SessionPoolConfig {
    SessionPoolConfig {
        // Node-local rollover stays adaptive; the startup lifetime gate bounds carriers globally.
        max_sessions: usize::MAX,
        max_streams_per_session,
        spread_sessions: false,
        max_session_age: None,
        ..SessionPoolConfig::default()
    }
}

#[derive(Clone, Debug)]
enum FailureCause {
    Message(Arc<str>),
    Shared(crate::SharedError),
    SourcePostAdmissionCancellation,
}

#[derive(Clone, Debug)]
struct Failure {
    kind: io::ErrorKind,
    cause: FailureCause,
}

#[derive(Debug)]
struct SourcePostAdmissionCancellation;

impl std::fmt::Display for SourcePostAdmissionCancellation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Mux.Cool UDP send was cancelled after queue admission")
    }
}

impl std::error::Error for SourcePostAdmissionCancellation {}

pub fn is_vless_source_post_admission_cancel(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|cause| cause.is::<SourcePostAdmissionCancellation>())
}

impl Failure {
    fn new(kind: io::ErrorKind, message: impl Into<Arc<str>>) -> Self {
        Self {
            kind,
            cause: FailureCause::Message(message.into()),
        }
    }

    fn source_post_admission_cancel() -> Self {
        Self {
            kind: io::ErrorKind::ConnectionAborted,
            cause: FailureCause::SourcePostAdmissionCancellation,
        }
    }

    fn from_io(error: io::Error, context: &'static str) -> Self {
        Self {
            kind: error.kind(),
            cause: FailureCause::Shared(crate::SharedError::fanout(
                crate::proxy::NodeFailure(anyhow::Error::new(error).context(context)).into(),
            )),
        }
    }

    fn io(&self) -> io::Error {
        match &self.cause {
            FailureCause::Message(message) => io::Error::new(self.kind, message.to_string()),
            FailureCause::Shared(error) => io::Error::new(self.kind, error.clone()),
            FailureCause::SourcePostAdmissionCancellation => {
                io::Error::new(self.kind, SourcePostAdmissionCancellation)
            }
        }
    }
}

#[derive(Clone, Debug)]
struct FrameSendFailure {
    failure: Failure,
    committed: bool,
}

struct WriterCommand {
    frame: Bytes,
    flush: bool,
    /// `None` when nobody awaits the write; failures still reach the session.
    done: Option<oneshot::Sender<Result<(), FrameSendFailure>>>,
}

#[derive(Clone)]
struct CarrierWriter {
    tx: mpsc::Sender<WriterCommand>,
    failure: Arc<OnceLock<Failure>>,
}

impl CarrierWriter {
    fn closed_failure(&self, message: &'static str) -> Failure {
        self.failure
            .get()
            .cloned()
            .unwrap_or_else(|| Failure::new(io::ErrorKind::BrokenPipe, message))
    }

    async fn send(&self, frame: Bytes, flush: bool) -> Result<(), FrameSendFailure> {
        self.send_inner(frame, flush, None, || {}).await
    }

    /// Run the binding update only after queue capacity is owned, with no await
    /// between that update, the admission marker, and command publication.
    async fn send_with_admission<F>(
        &self,
        frame: Bytes,
        flush: bool,
        admitted: &AtomicBool,
        before_publish: F,
    ) -> Result<(), FrameSendFailure>
    where
        F: FnOnce() + Send,
    {
        self.send_inner(frame, flush, Some(admitted), before_publish)
            .await
    }

    async fn send_inner<F>(
        &self,
        frame: Bytes,
        flush: bool,
        admitted: Option<&AtomicBool>,
        before_publish: F,
    ) -> Result<(), FrameSendFailure>
    where
        F: FnOnce() + Send,
    {
        let (done, wait) = oneshot::channel();
        let permit = self.tx.reserve().await.map_err(|_| FrameSendFailure {
            failure: self.closed_failure("Mux.Cool carrier writer closed"),
            committed: false,
        })?;
        before_publish();
        if let Some(admitted) = admitted {
            admitted.store(true, Ordering::Release);
        }
        permit.send(WriterCommand {
            frame,
            flush,
            done: Some(done),
        });
        wait.await.unwrap_or_else(|_| {
            Err(FrameSendFailure {
                failure: self
                    .closed_failure("Mux.Cool carrier writer stopped before acknowledgement"),
                committed: true,
            })
        })
    }

    async fn flush(&self) -> io::Result<()> {
        self.send(Bytes::new(), true)
            .await
            .map_err(|error| error.failure.io())
    }
}

struct QueuedPayload {
    payload: Bytes,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

struct UdpDestination {
    peer: SocketAddr,
    target_domain: Option<Arc<str>>,
    hopping: bool,
}

enum ChildSink {
    Tcp {
        tx: mpsc::Sender<QueuedPayload>,
        failure: Arc<Mutex<Option<Failure>>>,
        ended: Arc<AtomicBool>,
    },
    Udp {
        queue: Arc<UdpQueue>,
        failure: Arc<Mutex<Option<Failure>>>,
        ended: Arc<AtomicBool>,
    },
}

impl ChildSink {
    fn set_failure(&self, failure: Failure) {
        let state = match self {
            Self::Tcp { failure: state, .. } | Self::Udp { failure: state, .. } => state,
        };
        *state.lock() = Some(failure);
        if let Self::Udp { queue, .. } = self {
            queue.close(true);
        }
    }

    fn set_ended(&self) {
        let ended = match self {
            Self::Tcp { ended, .. } | Self::Udp { ended, .. } => ended,
        };
        ended.store(true, Ordering::Release);
        if let Self::Udp { queue, .. } = self {
            queue.close(true);
        }
    }
}

pub struct VlessCoolSession {
    lease: super::SessionLease,
    receive_budget: Arc<tokio::sync::Semaphore>,
    udp_receive_budget: Arc<tokio::sync::Semaphore>,
    next_id: AtomicU16,
    zero_id_issued: AtomicBool,
    writer: CarrierWriter,
    children: Mutex<HashMap<u16, ChildSink>>,
    child_epoch: std::sync::atomic::AtomicU64,
    ending_ids: Mutex<HashSet<u16>>,
    tasks: Mutex<Vec<tokio::task::AbortHandle>>,
    task_scope: crate::runtime::TaskScope,
}

impl std::fmt::Debug for VlessCoolSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VlessCoolSession")
            .field("state", &self.state())
            .field("active_streams", &self.active_streams())
            .field("next_id", &self.next_id.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

struct ChildCancellationGuard {
    session: Arc<VlessCoolSession>,
    id: u16,
    armed: bool,
}

impl ChildCancellationGuard {
    fn new(session: &Arc<VlessCoolSession>, id: u16) -> Self {
        Self {
            session: Arc::clone(session),
            id,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for ChildCancellationGuard {
    fn drop(&mut self) {
        if self.armed {
            self.session.fail_child(
                self.id,
                Failure::new(
                    io::ErrorKind::ConnectionAborted,
                    "Mux.Cool logical open or send was cancelled",
                ),
            );
            let _ = self.session.schedule_end(self.id);
        }
    }
}

impl VlessCoolSession {
    fn install_task(&self, task: Option<tokio::task::AbortHandle>) {
        let Some(task) = task else { return };
        let mut tasks = self.tasks.lock();
        if self.is_closed() {
            task.abort();
        } else {
            tasks.push(task);
        }
    }

    fn schedule_end(self: &Arc<Self>, id: u16) -> io::Result<()> {
        let unissued = if id == 0 {
            !self.zero_id_issued.load(Ordering::Acquire)
        } else {
            id > MAX_STREAMS_PER_SESSION as u16 || id >= self.next_id.load(Ordering::Acquire)
        };
        if unissued {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Mux.Cool peer referenced an unissued session ID",
            ));
        }
        tokio::runtime::Handle::try_current().map_err(|error| {
            io::Error::other(format!(
                "Mux.Cool END scheduling requires a Tokio runtime: {error}"
            ))
        })?;
        if !self.ending_ids.lock().insert(id) {
            return Ok(());
        }
        let session = Arc::clone(self);
        let writer = self.writer.clone();
        let spawned = self.task_scope.spawn(async move {
            let failure =
                match tokio::time::timeout(WRITER_IO_TIMEOUT, writer.send(end_frame(id), true))
                    .await
                {
                    Ok(Ok(())) => return,
                    Ok(Err(error)) => error.failure,
                    Err(_) => Failure::from_io(
                        io::Error::new(io::ErrorKind::TimedOut, "Mux.Cool END delivery timed out"),
                        "Mux.Cool carrier stalled",
                    ),
                };
            session.fail(failure);
        });
        if spawned.is_none() {
            self.fail(Failure::new(
                io::ErrorKind::Interrupted,
                "Mux.Cool runtime owner closed before END delivery",
            ));
            return Err(io::ErrorKind::Interrupted.into());
        }
        Ok(())
    }

    fn fail(&self, failure: Failure) {
        // Even a losing set waits for publication before acknowledgements can disappear.
        if self.writer.failure.set(failure.clone()).is_err() {
            return;
        }
        self.lease.close();
        let children = {
            let mut children = self.children.lock();
            let old = std::mem::take(&mut *children);
            self.child_epoch.fetch_add(1, Ordering::Release);
            old
        };
        for child in children.values() {
            child.set_failure(failure.clone());
        }
        for task in self.tasks.lock().drain(..) {
            task.abort();
        }
        self.lease.notify();
    }

    fn allocate_id(&self) -> Result<u16, OpenError> {
        if self.state() != SessionState::Active {
            return Err(OpenError::Draining(anyhow::anyhow!(
                "Mux.Cool carrier is draining"
            )));
        }
        let id = self.next_id.fetch_add(1, Ordering::AcqRel);
        if id == 0 || id > MAX_STREAMS_PER_SESSION as u16 {
            self.begin_drain();
            return Err(OpenError::Draining(anyhow::anyhow!(
                "Mux.Cool carrier exhausted its session IDs"
            )));
        }
        if id == MAX_STREAMS_PER_SESSION as u16 {
            self.begin_drain();
        }
        Ok(id)
    }

    fn insert_child(&self, id: u16, child: ChildSink) -> io::Result<()> {
        let mut children = self.children.lock();
        if children.contains_key(&id) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "Mux.Cool session ID already exists",
            ));
        }
        children.insert(id, child);
        self.child_epoch.fetch_add(1, Ordering::Release);
        if id == 0 {
            self.zero_id_issued.store(true, Ordering::Release);
        }
        Ok(())
    }

    fn detach(&self, id: u16) -> Option<ChildSink> {
        let mut children = self.children.lock();
        let child = children.remove(&id)?;
        self.child_epoch.fetch_add(1, Ordering::Release);
        Some(child)
    }

    fn remove_child(&self, id: u16) {
        if let Some(ChildSink::Udp { queue, .. }) = self.detach(id) {
            queue.close(false);
        }
    }

    fn end_child(&self, id: u16) {
        if let Some(child) = self.detach(id) {
            child.set_ended();
        }
    }

    fn fail_child(&self, id: u16, failure: Failure) {
        if let Some(child) = self.detach(id) {
            child.set_failure(failure);
        }
    }

    fn fail_slow_tcp(self: &Arc<Self>, id: u16, message: &'static str) -> io::Result<()> {
        self.fail_child(id, Failure::new(io::ErrorKind::ConnectionReset, message));
        self.schedule_end(id)
    }

    fn dispatch_udp(
        self: &Arc<Self>,
        id: u16,
        terminal: bool,
        metadata: &[u8],
        queue: &UdpQueue,
        data: Vec<u8>,
    ) -> io::Result<Dispatch> {
        let peer = queue
            .destination
            .get()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "XUDP peer replied before the first NEW destination was committed",
                )
            })
            .and_then(|destination| {
                parse_keep_peer(
                    metadata,
                    destination.peer,
                    crate::proxy::addr::ReplyDomain {
                        name: destination.target_domain.as_deref(),
                        hopping: destination.hopping,
                    },
                )
            });
        let result = match peer {
            Ok(Some(peer)) => queue.push(id, data, peer),
            Ok(None) => Dispatch::Ordinary,
            Err(error) => {
                self.fail_child(id, Failure::from_io(error, "invalid XUDP KEEP frame"));
                if !terminal {
                    self.schedule_end(id)?;
                }
                return Ok(Dispatch::Ordinary);
            }
        };
        if terminal {
            self.end_child(id);
            return Ok(Dispatch::Ordinary);
        }
        Ok(result)
    }

    async fn dispatch(
        self: &Arc<Self>,
        frame: IncomingFrame<impl AsRef<[u8]>>,
    ) -> io::Result<Dispatch> {
        if frame.status == STATUS_KEEPALIVE {
            return Ok(Dispatch::Ordinary);
        }
        if frame.status == STATUS_NEW {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Mux.Cool server sent forbidden NEW frame",
            ));
        }
        if !matches!(frame.status, STATUS_KEEP | STATUS_END) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Mux.Cool frame has unknown status",
            ));
        }

        let terminal = frame.status == STATUS_END;
        if frame.options & OPTION_ERROR != 0 {
            let error =
                anyhow::anyhow!("Mux.Cool peer closed the logical connection with an error");
            let error = if matches!(
                self.children.lock().get(&frame.id),
                Some(ChildSink::Udp { .. })
            ) {
                anyhow::Error::new(crate::proxy::NodeFailure(error))
            } else {
                anyhow::Error::new(crate::proxy::TargetFailure(error))
            };
            self.fail_child(
                frame.id,
                Failure {
                    kind: io::ErrorKind::ConnectionReset,
                    cause: FailureCause::Shared(crate::SharedError::fanout(error)),
                },
            );
            return Ok(Dispatch::Ordinary);
        }
        if terminal && frame.payload.is_none() {
            self.end_child(frame.id);
            return Ok(Dispatch::Ordinary);
        }

        let Some(payload) = frame.payload else {
            return Ok(Dispatch::Ordinary);
        };
        let tx = {
            let children = self.children.lock();
            match children.get(&frame.id) {
                Some(ChildSink::Tcp { tx, .. }) => Some(tx.clone()),
                // A child registered while its body was being read.
                Some(ChildSink::Udp { queue, .. }) => {
                    let queue = queue.clone();
                    drop(children);
                    return self.dispatch_udp(
                        frame.id,
                        terminal,
                        frame.metadata.as_ref(),
                        &queue,
                        payload.to_vec(),
                    );
                }
                None => None,
            }
        };
        let Some(tx) = tx else {
            if !terminal {
                self.schedule_end(frame.id)?;
            }
            return Ok(Dispatch::Ordinary);
        };
        if !payload.is_empty() {
            let deadline = Instant::now() + RECEIVE_BACKPRESSURE_WAIT;
            let budget = Arc::clone(&self.receive_budget);
            let permit = match Arc::clone(&budget).try_acquire_many_owned(payload.len() as u32) {
                Ok(permit) => permit,
                Err(_) => match tokio::time::timeout_at(
                    deadline,
                    budget.acquire_many_owned(payload.len() as u32),
                )
                .await
                {
                    Ok(Ok(permit)) => permit,
                    Ok(Err(_)) | Err(_) => {
                        self.fail_slow_tcp(
                            frame.id,
                            "Mux.Cool logical TCP receive budget stalled",
                        )?;
                        return Ok(Dispatch::Ordinary);
                    }
                },
            };
            let queued = QueuedPayload {
                payload,
                _permit: permit,
            };
            match tx.try_send(queued) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(queued)) => {
                    match tokio::time::timeout_at(deadline, tx.send(queued)).await {
                        Ok(Ok(())) => {}
                        Ok(Err(_)) => {
                            self.remove_child(frame.id);
                            self.schedule_end(frame.id)?;
                        }
                        Err(_) => {
                            self.fail_slow_tcp(
                                frame.id,
                                "Mux.Cool logical TCP consumer stopped draining",
                            )?;
                        }
                    }
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.remove_child(frame.id);
                    self.schedule_end(frame.id)?;
                }
            }
        }
        if terminal {
            self.end_child(frame.id);
        }
        Ok(Dispatch::Ordinary)
    }
}

impl Drop for VlessCoolSession {
    fn drop(&mut self) {
        for task in self.tasks.get_mut().drain(..) {
            task.abort();
        }
    }
}

impl super::LeaseOwner for VlessCoolSession {
    fn lease(&self) -> &super::SessionLease {
        &self.lease
    }

    fn close_carrier(&self) {
        self.fail(Failure::new(
            io::ErrorKind::ConnectionAborted,
            "Mux.Cool carrier closed",
        ));
    }
}

async fn run_writer<W: AsyncWrite + Unpin>(
    mut stream: W,
    mut rx: mpsc::Receiver<WriterCommand>,
    session: std::sync::Weak<VlessCoolSession>,
) {
    while let Some(command) = rx.recv().await {
        let mut offset = 0;
        let result = tokio::time::timeout(WRITER_IO_TIMEOUT, async {
            while offset < command.frame.len() {
                let written = stream.write(&command.frame[offset..]).await?;
                if written == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
                offset += written;
            }
            if command.flush {
                stream.flush().await?;
            }
            Ok(())
        })
        .await
        .unwrap_or_else(|_| {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Mux.Cool carrier write timed out",
            ))
        });
        match result {
            Ok(()) => {
                if let Some(done) = command.done {
                    let _ = done.send(Ok(()));
                }
            }
            Err(error) => {
                let failure = FrameSendFailure {
                    failure: Failure::from_io(error, "Mux.Cool carrier write failed"),
                    committed: offset != 0,
                };
                if let Some(session) = session.upgrade() {
                    session.fail(failure.failure.clone());
                }
                if let Some(done) = command.done {
                    let _ = done.send(Err(failure));
                }
                return;
            }
        }
    }
}

struct CachedUdp {
    epoch: u64,
    id: u16,
    queue: std::sync::Weak<UdpQueue>,
}

impl CachedUdp {
    fn resolve(
        cache: &mut Option<Self>,
        session: &VlessCoolSession,
        id: u16,
    ) -> Option<Arc<UdpQueue>> {
        if let Some(route) = cache
            && route.id == id
            && route.epoch == session.child_epoch.load(Ordering::Acquire)
        {
            return route.queue.upgrade();
        }
        *cache = None;
        let children = session.children.lock();
        let ChildSink::Udp { queue, .. } = children.get(&id)? else {
            return None;
        };
        *cache = Some(Self {
            id,
            epoch: session.child_epoch.load(Ordering::Acquire),
            queue: Arc::downgrade(queue),
        });
        Some(queue.clone())
    }
}

async fn run_reader<R: AsyncRead + Unpin>(stream: R, session: std::sync::Weak<VlessCoolSession>) {
    let mut stream = crate::proxy::packet::frames::mux_reader(stream);
    let mut metadata = [0; MAX_METADATA];
    let mut frames = 0;
    let mut udp_bytes = 0;
    let mut udp_child = None;
    let mut cache = None;
    loop {
        let read = async {
            let (mut frame, len) = codec::read_header(&mut stream, &mut metadata).await?;
            let mut udp = None;
            if let Some(len) = len {
                let queue = if matches!(frame.status, STATUS_KEEP | STATUS_END)
                    && frame.options & OPTION_ERROR == 0
                {
                    session
                        .upgrade()
                        .and_then(|s| CachedUdp::resolve(&mut cache, &s, frame.id))
                } else {
                    None
                };
                if let Some(queue) = queue {
                    let mut data = queue.buffer(len);
                    drop(queue);
                    stream.read_exact(&mut data).await?;
                    udp = Some(data);
                } else {
                    frame.payload = Some(
                        crate::proxy::packet::frames::read_body(&mut stream, len, "early eof")
                            .await?,
                    );
                }
            }
            Ok::<_, io::Error>((frame, udp))
        }
        .await;
        let Some(session) = session.upgrade() else {
            return;
        };
        let (frame, udp) = match read {
            Ok(frame) => frame,
            Err(error) => {
                session.fail(Failure::from_io(error, "Mux.Cool carrier read failed"));
                return;
            }
        };
        let result = if let Some(data) = udp {
            // The child can retire while a partial body is suspended. Never
            // deliver a prior generation's body to a different queue.
            let original = cache.as_ref().and_then(|route| route.queue.upgrade());
            let terminal = frame.status == STATUS_END;
            match original {
                Some(queue)
                    if cache.as_ref().is_some_and(|c| {
                        c.epoch == session.child_epoch.load(Ordering::Acquire)
                    }) || CachedUdp::resolve(&mut cache, &session, frame.id)
                        .is_some_and(|live| Arc::ptr_eq(&live, &queue)) =>
                {
                    session.dispatch_udp(frame.id, terminal, frame.metadata, &queue, data)
                }
                _ if !terminal => session.schedule_end(frame.id).map(|()| Dispatch::Ordinary),
                _ => Ok(Dispatch::Ordinary),
            }
        } else {
            cache = None;
            session.dispatch(frame).await
        };
        if !matches!(result, Ok(Dispatch::Xudp { .. } | Dispatch::QueueFilled)) {
            cache = None;
        }
        frames += 1;
        // Yielding after exactly one native batch lets the child drain its queue
        // before it can observe backlog. Extend only a single XUDP child's run,
        // stopping before another same-size packet would cross the byte budget.
        let yield_now = match result {
            Ok(Dispatch::QueueFilled) => true,
            Ok(Dispatch::Xudp { id, len }) if frames == 1 || udp_child == Some(id) => {
                udp_child = Some(id);
                udp_bytes += len;
                frames >= honk_netstack::MAX_USO_TX.min(UDP_QUEUE_CAPACITY)
                    || udp_bytes + len > usize::from(u16::MAX)
            }
            Ok(_) => {
                udp_child = None;
                frames >= READER_YIELD_INTERVAL
            }
            Err(error) => {
                session.fail(Failure::from_io(error, "invalid Mux.Cool frame"));
                return;
            }
        };
        if yield_now {
            frames = 0;
            udp_bytes = 0;
            udp_child = None;
            tokio::task::yield_now().await;
        }
    }
}

pub(crate) fn connect(
    stream: Box<dyn AsyncReadWrite>,
    active_limit: usize,
) -> Arc<VlessCoolSession> {
    let (reader, writer) = tokio::io::split(stream);
    let (tx, rx) = mpsc::channel(WRITER_QUEUE_CAPACITY);
    let session = Arc::new(VlessCoolSession {
        lease: super::SessionLease::new(active_limit),
        next_id: AtomicU16::new(1),
        zero_id_issued: AtomicBool::new(false),
        writer: CarrierWriter {
            tx,
            failure: Arc::new(OnceLock::new()),
        },
        children: Mutex::new(HashMap::new()),
        child_epoch: Default::default(),
        ending_ids: Mutex::new(HashSet::new()),
        receive_budget: Arc::new(tokio::sync::Semaphore::new(RECEIVE_BYTE_BUDGET)),
        udp_receive_budget: Arc::new(tokio::sync::Semaphore::new(UDP_RECEIVE_BYTE_BUDGET)),
        tasks: Mutex::new(Vec::with_capacity(2)),
        task_scope: crate::runtime::TaskScope::capture(),
    });
    let writer_task = crate::runtime::spawn_owned(run_writer(writer, rx, Arc::downgrade(&session)));
    session.install_task(writer_task);
    let reader_task = crate::runtime::spawn_owned(run_reader(reader, Arc::downgrade(&session)));
    session.install_task(reader_task);
    session
}

impl MuxSession for VlessCoolSession {
    type Stream = VlessCoolStream;
    type Packet = VlessXudpTransport;

    fn open_stream(
        self: Arc<Self>,
        permit: SessionPermit<Self>,
        target: SocketAddr,
        target_domain: Option<&str>,
    ) -> impl Future<Output = Result<Self::Stream, OpenError>> + Send {
        open_tcp(self, permit, target, target_domain)
    }

    fn open_packet(
        self: Arc<Self>,
        permit: SessionPermit<Self>,
        target: SocketAddr,
        target_domain: Option<&str>,
    ) -> impl Future<Output = Result<Arc<Self::Packet>, OpenError>> + Send {
        open_xudp(self, permit, target, target_domain, [0; 8])
    }
}

#[cfg(test)]
mod tests;
