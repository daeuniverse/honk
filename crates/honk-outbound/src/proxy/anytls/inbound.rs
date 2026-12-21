//! Pool-wide payload ownership, frame demultiplexing, and TCP stream reads.

use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll, ready};

use bytes::{Bytes, BytesMut};
use honk_netstack::TcpChunk;
use parking_lot::Mutex;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, TryAcquireError, mpsc};
use tokio::time::Instant;
use tracing::{debug, warn};

use super::{
    AnyTlsSession, AnyTlsStream, BoxedReader, CMD_ALERT, CMD_FIN, CMD_HEART_REQUEST,
    CMD_HEART_RESPONSE, CMD_PSH, CMD_SERVER_SETTINGS, CMD_SETTINGS, CMD_SYN, CMD_SYNACK,
    CMD_UPDATE_PADDING_SCHEME, CMD_WASTE, MAX_STREAM_ERROR_SOURCE_BYTES, OVERFLOW_EMERGENCY_WAIT,
    OVERFLOW_STALL_GRACE, StreamEvent, StreamSink, drain_frame_body, read_frame_body,
    read_frame_header, server_synack_setting,
};

pub(super) struct BudgetWait(Arc<AnyTlsSession>);

impl BudgetWait {
    fn new(session: &Arc<AnyTlsSession>) -> Self {
        let previous = session.inbound_budget_epoch.fetch_add(1, Ordering::SeqCst);
        debug_assert_eq!(previous & 1, 0, "only one demux may wait per session");
        Self(Arc::clone(session))
    }
}

impl Drop for BudgetWait {
    fn drop(&mut self) {
        let previous = self.0.inbound_budget_epoch.fetch_add(1, Ordering::SeqCst);
        debug_assert_eq!(previous & 1, 1, "budget wait state must be active");
    }
}

pub(super) const INBOUND_PAYLOAD_BUDGET: usize = 12 * 1024 * 1024;

pub(super) struct InboundPayloadBudget {
    tcp_permits: Arc<Semaphore>,
    uot_permits: Arc<Semaphore>,
    sessions: Mutex<Vec<Weak<AnyTlsSession>>>,
}

impl std::fmt::Debug for InboundPayloadBudget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InboundPayloadBudget")
            .field("tcp_available", &self.tcp_permits.available_permits())
            .finish()
    }
}

impl InboundPayloadBudget {
    pub(super) fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            tcp_permits: Arc::new(Semaphore::new(limit)),
            uot_permits: Arc::new(Semaphore::new(limit)),
            sessions: Mutex::new(Vec::new()),
        })
    }

    pub(super) fn register(&self, session: &Arc<AnyTlsSession>) {
        let mut sessions = self.sessions.lock();
        sessions.retain(|session| session.strong_count() != 0);
        sessions.push(Arc::downgrade(session));
    }

    pub(super) async fn acquire(
        &self,
        owner: &Arc<AnyTlsSession>,
        sid: u32,
        len: usize,
    ) -> Result<(Option<OwnedSemaphorePermit>, Option<BudgetWait>), tokio::sync::AcquireError> {
        let count = u32::try_from(len).expect("AnyTLS frame length fits u32");
        if let Ok(permit) = Arc::clone(&self.tcp_permits).try_acquire_many_owned(count) {
            return Ok((Some(permit), None));
        }
        let permits = Arc::clone(&self.tcp_permits);
        if permits.is_closed() {
            return permits
                .acquire_many_owned(count)
                .await
                .map(|permit| (Some(permit), None));
        }

        let waiting = BudgetWait::new(owner);
        let acquire = permits.acquire_many_owned(count);
        tokio::pin!(acquire);
        loop {
            tokio::select! {
                biased;
                result = &mut acquire => {
                    return result.map(|permit| (Some(permit), Some(waiting)));
                }
                _ = tokio::time::sleep(OVERFLOW_EMERGENCY_WAIT) => {
                    if !owner.tcp_sink_is_live(sid) {
                        return Ok((None, Some(waiting)));
                    }
                    self.reap_stalled();
                }
            }
        }
    }

    pub(super) fn try_acquire(&self, len: usize) -> Result<OwnedSemaphorePermit, TryAcquireError> {
        Arc::clone(&self.uot_permits)
            .try_acquire_many_owned(u32::try_from(len).expect("AnyTLS frame length fits u32"))
    }

    #[cfg(test)]
    pub(super) fn available_permits(&self) -> usize {
        self.tcp_permits.available_permits()
    }

    fn reap_stalled(&self) {
        let sessions = {
            let mut registered = self.sessions.lock();
            let mut sessions = Vec::with_capacity(registered.len());
            registered.retain(|session| {
                if let Some(session) = session.upgrade() {
                    sessions.push(session);
                    true
                } else {
                    false
                }
            });
            sessions
        };
        let now = Instant::now();
        let victim = sessions
            .into_iter()
            .filter_map(|session| {
                session
                    .oldest_inbound_stall()
                    .map(|(since, sid)| (since, session.seq, sid, session))
            })
            .min_by_key(|(since, seq, sid, _)| (*since, *seq, *sid));
        if let Some((since, _, sid, session)) = victim
            && now.saturating_duration_since(since) >= OVERFLOW_STALL_GRACE
        {
            session.reap_inbound_stall(sid, now);
        }
    }
}

#[derive(Debug)]
struct RetentionState {
    bytes: usize,
    last_progress_at: Option<Instant>,
}

pub(super) struct TcpInbound {
    chunk: std::sync::atomic::AtomicUsize,
    delivery: Mutex<()>,
    retention: Mutex<RetentionState>,
    receive: Weak<Mutex<TcpReceiveState>>,
}

impl TcpInbound {
    pub(super) fn new(receive: &Arc<Mutex<TcpReceiveState>>) -> Arc<Self> {
        Arc::new(Self {
            chunk: Default::default(),
            delivery: Mutex::new(()),
            retention: Mutex::new(RetentionState {
                bytes: 0,
                last_progress_at: None,
            }),
            receive: Arc::downgrade(receive),
        })
    }

    pub(super) fn delivery_guard(&self) -> parking_lot::MutexGuard<'_, ()> {
        self.delivery.lock()
    }

    fn retain(&self, bytes: usize) {
        let mut state = self.retention.lock();
        if state.bytes == 0 {
            state.last_progress_at = Some(Instant::now());
        }
        state.bytes += bytes;
    }

    fn release(&self, bytes: usize, consumed: bool) {
        let mut state = self.retention.lock();
        assert!(state.bytes >= bytes, "AnyTLS inbound retention underflow");
        state.bytes -= bytes;
        if state.bytes == 0 {
            state.last_progress_at = None;
        } else if consumed {
            state.last_progress_at = Some(Instant::now());
        }
    }

    fn note_progress(&self) {
        let mut state = self.retention.lock();
        if state.bytes != 0 {
            state.last_progress_at = Some(Instant::now());
        }
    }

    pub(super) fn stalled_since(&self) -> Option<Instant> {
        let state = self.retention.lock();
        (state.bytes != 0)
            .then_some(state.last_progress_at)
            .flatten()
    }

    pub(super) fn reap_if_stalled<T>(
        &self,
        now: Instant,
        reap: impl FnOnce() -> T,
    ) -> Option<(Instant, usize, T)> {
        let receive = self.receive.upgrade()?;
        let mut receive = receive.lock();
        let (since, bytes) = {
            let state = self.retention.lock();
            (state.last_progress_at?, state.bytes)
        };
        if bytes == 0 || now.saturating_duration_since(since) < OVERFLOW_STALL_GRACE {
            return None;
        }
        let result = reap();
        receive.reset = true;
        receive.discard_payloads();
        Some((since, bytes, result))
    }
}

pub(super) struct TcpReceiveState {
    pub(super) rx: mpsc::Receiver<StreamEvent>,
    pub(super) read_buf: Option<InboundPayload>,
    pub(super) read_pos: usize,
    pending: VecDeque<StreamEvent>,
    reset: bool,
}

impl TcpReceiveState {
    pub(super) fn new(rx: mpsc::Receiver<StreamEvent>) -> Self {
        Self {
            rx,
            read_buf: None,
            read_pos: 0,
            pending: VecDeque::new(),
            reset: false,
        }
    }

    pub(super) fn discard_payloads(&mut self) {
        self.rx.close();
        self.pending.clear();
        self.read_buf = None;
        self.read_pos = 0;
        while self.rx.try_recv().is_ok() {}
    }

    pub(super) fn was_reset(&self) -> bool {
        self.reset
    }
}

// One PSH still owns one mailbox entry and one permit, irrespective of
// the TCP chunk size. Bound inline scatter metadata by a mailbox quantum.
pub(super) const BODY_PARTS: usize = super::STREAM_QUEUE_CAP / 8;

pub(super) enum Body {
    Flat(Bytes),
    Buffer(BytesMut),
    Chunks([Box<[u8]>; BODY_PARTS]),
}

impl From<Bytes> for Body {
    fn from(data: Bytes) -> Self {
        Self::Flat(data)
    }
}

impl Body {
    fn at(&self, pos: usize) -> &[u8] {
        match self {
            Self::Flat(data) => &data[pos..],
            Self::Buffer(data) => &data[pos..],
            Self::Chunks(parts) => {
                let size = parts[0].len();
                &parts[pos / size][pos % size..]
            }
        }
    }

    fn recycle(&mut self) {
        match self {
            Self::Flat(_) => {}
            Self::Buffer(buf) => super::recycle_frame(std::mem::take(buf)),
            Self::Chunks(parts) => {
                for part in parts.iter_mut().take_while(|p| !p.is_empty()) {
                    super::cache_frame(super::CachedFrame::Chunk(std::mem::take(part)));
                }
            }
        }
    }
}

async fn read_tcp_body<R: tokio::io::AsyncRead + Unpin>(
    read: &mut R,
    len: usize,
    chunk: usize,
) -> io::Result<Body> {
    use crate::proxy::packet::frames::read_body_into;
    const EOF: &str = "AnyTLS frame body ended early";
    if len == 0 {
        return Ok(Body::Flat(Bytes::new()));
    }
    if chunk == 0 || !len.is_multiple_of(chunk) || len / chunk > BODY_PARTS {
        return read_body_into(read, len, EOF, super::frame_buffer(len))
            .await
            .map(Body::Buffer);
    }
    let mut parts = std::array::from_fn(|_| Box::<[u8]>::default());
    for slot in &mut parts[..len / chunk] {
        *slot = super::frame_chunk(chunk);
        tokio::io::AsyncReadExt::read_exact(read, slot)
            .await
            .map_err(|e| {
                if e.kind() == io::ErrorKind::UnexpectedEof {
                    io::Error::new(e.kind(), EOF)
                } else {
                    e
                }
            })?;
    }
    Ok(Body::Chunks(parts))
}

pub(super) struct InboundPayload {
    data: Body,
    credit: Option<OwnedSemaphorePermit>,
    retention: Option<Arc<TcpInbound>>,
}

impl std::fmt::Debug for InboundPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InboundPayload")
            .field("len", &self.len())
            .finish()
    }
}

impl InboundPayload {
    pub(super) fn new(data: Bytes, credit: OwnedSemaphorePermit) -> Self {
        debug_assert_eq!(data.len(), credit.num_permits());
        Self {
            data: data.into(),
            credit: Some(credit),
            retention: None,
        }
    }

    pub(super) fn for_tcp(
        data: impl Into<Body>,
        credit: OwnedSemaphorePermit,
        retention: Arc<TcpInbound>,
    ) -> Self {
        retention.retain(credit.num_permits());
        Self {
            data: data.into(),
            credit: Some(credit),
            retention: Some(retention),
        }
    }

    #[cfg(test)]
    pub(super) fn for_test(data: Vec<u8>) -> Self {
        let permits = Arc::new(Semaphore::new(data.len()));
        let credit = permits
            .try_acquire_many_owned(data.len() as u32)
            .expect("test payload budget");
        Self::new(Bytes::from(data), credit)
    }

    // A full read records progress and releases retention under one lock.
    fn consumed(mut self) {
        if let Some(retention) = self.retention.take() {
            retention.release(self.len(), true);
            if self.len() >= 4096 {
                self.data.recycle();
            }
        }
    }

    pub(super) fn len(&self) -> usize {
        self.credit.as_ref().unwrap().num_permits()
    }

    fn note_progress(&self) {
        if let Some(retention) = &self.retention {
            retention.note_progress();
        }
    }

    pub(super) fn into_parts(mut self) -> (Bytes, OwnedSemaphorePermit) {
        debug_assert!(self.retention.is_none());
        let Body::Flat(data) = std::mem::replace(&mut self.data, Body::Flat(Bytes::new())) else {
            unreachable!("UoT payload")
        };
        let credit = self.credit.take().expect("inbound payload owns credit");
        (data, credit)
    }
}

impl Drop for InboundPayload {
    fn drop(&mut self) {
        if let Some(retention) = &self.retention {
            retention.release(self.len(), false);
        }
    }
}

#[cfg(test)]
impl PartialEq<Vec<u8>> for InboundPayload {
    fn eq(&self, other: &Vec<u8>) -> bool {
        self.data.at(0) == other.as_slice()
    }
}

/// Peer silence mid-frame after a budget wait. Independent of the overflow
/// reap grace: that one is tuned for reader progress, this one for a peer
/// that stops sending a frame body it announced.
const FRAME_BODY_STALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

async fn complete_frame_body<T>(
    budget_waited: bool,
    body: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    if !budget_waited {
        return body.await;
    }
    tokio::time::timeout(FRAME_BODY_STALL_TIMEOUT, body)
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "AnyTLS frame body stalled after inbound budget wait",
            )
        })?
}

// All UoT streams share the demux. A trickle of progress cannot buy a fresh grace.
const UOT_DRAIN_GRACE: std::time::Duration = std::time::Duration::from_millis(100);

struct UotGrace {
    remaining: std::time::Duration,
    last_wait_end: Option<Instant>,
}

impl UotGrace {
    fn deadline(&self) -> Option<Instant> {
        let now = Instant::now();
        let mut remaining = self.remaining;
        if let Some(end) = self.last_wait_end {
            // Fractional refills would let each stalled SID round up to a timer tick.
            let millis = (now - end).as_millis() / 20;
            remaining =
                (remaining + std::time::Duration::from_millis(millis as u64)).min(UOT_DRAIN_GRACE);
        }
        (!remaining.is_zero()).then_some(now + remaining)
    }

    fn finish(&mut self, deadline: Instant) {
        let now = Instant::now();
        self.remaining = deadline.saturating_duration_since(now);
        self.last_wait_end = Some(now);
    }
}

async fn reserve_uot<'a>(
    session: &Arc<AnyTlsSession>,
    tx: &'a mpsc::Sender<StreamEvent>,
    len: usize,
    grace: &UotGrace,
    wait: &mut Option<(Instant, BudgetWait)>,
) -> Result<Option<(mpsc::Permit<'a, StreamEvent>, OwnedSemaphorePermit)>, &'static str> {
    let mut deadline = || {
        if let Some((at, _)) = wait {
            return Some(*at);
        }
        let at = grace.deadline()?;
        *wait = Some((at, BudgetWait::new(session)));
        Some(at)
    };
    let queue = match tx.try_reserve() {
        Ok(q) => q,
        Err(mpsc::error::TrySendError::Closed(_)) => return Ok(None),
        Err(mpsc::error::TrySendError::Full(_)) => {
            match tokio::time::timeout_at(deadline().ok_or("queue_full")?, tx.reserve()).await {
                Ok(Ok(q)) => q,
                Ok(Err(_)) => return Ok(None),
                Err(_) => return Err("queue_full"),
            }
        }
    };
    let budget = &session.inbound_payload_budget;
    let credit = match budget.try_acquire(len) {
        Ok(c) => c,
        Err(TryAcquireError::Closed) => return Err("budget_exhausted"),
        Err(TryAcquireError::NoPermits) => {
            let acquire = Arc::clone(&budget.uot_permits).acquire_many_owned(len as u32);
            tokio::time::timeout_at(deadline().ok_or("budget_exhausted")?, acquire)
                .await
                .ok()
                .and_then(Result::ok)
                .ok_or("budget_exhausted")?
        }
    };
    Ok(Some((queue, credit)))
}

// Never keep a channel open across a suspended header/body read. The
// demux is the sole producer, but retirement and budget reaping can race it.
pub(super) struct TcpRoute {
    pub(super) sid: u32,
    epoch: u64,
    tx: mpsc::WeakSender<StreamEvent>,
    pub(super) inbound: Weak<TcpInbound>,
}

impl TcpRoute {
    fn current(&self, session: &AnyTlsSession, sid: u32) -> bool {
        self.sid == sid && session.routes_epoch.load(Ordering::Acquire) == self.epoch
    }

    pub(super) fn sender(&self, session: &AnyTlsSession) -> Option<mpsc::Sender<StreamEvent>> {
        let tx = self.tx.upgrade()?;
        if session.is_closed() || tx.is_closed() {
            return None;
        }
        // An unrelated stream may have changed while waiting for credit or data.
        if !self.current(session, self.sid) {
            let streams = session.streams.lock().unwrap();
            if !matches!(streams.get(&self.sid), Some(StreamSink::Tcp(live)) if live.same_channel(&tx))
                || !session
                    .tcp_inbound
                    .lock()
                    .get(&self.sid)
                    .is_some_and(|live| std::ptr::eq(Arc::as_ptr(live), self.inbound.as_ptr()))
            {
                return None;
            }
        }
        Some(tx)
    }
}

pub(super) enum Route<T = TcpRoute> {
    Tcp(T),
    Uot(mpsc::Sender<StreamEvent>),
}

impl Route {
    pub(super) fn resolve(session: &AnyTlsSession, sid: u32) -> Option<Self> {
        let streams = session.streams.lock().unwrap();
        match streams.get(&sid)? {
            StreamSink::Uot(tx) => Some(Self::Uot(tx.clone())),
            StreamSink::Tcp(tx) => {
                let registered = session.tcp_inbound.lock();
                Some(Self::Tcp(TcpRoute {
                    sid,
                    epoch: session.routes_epoch.load(Ordering::Acquire),
                    tx: tx.downgrade(),
                    inbound: Arc::downgrade(registered.get(&sid)?),
                }))
            }
        }
    }
}

// A linear search over a handful of weak routes also handles non-consecutive
// or colliding SIDs. A UoT Sender must never survive its admission attempt.
#[derive(Default)]
struct Routes {
    entries: [Option<TcpRoute>; 4],
    next: usize,
}
impl Routes {
    fn lookup(&mut self, session: &AnyTlsSession, sid: u32) -> Option<Route<&TcpRoute>> {
        let epoch = session.routes_epoch.load(Ordering::Acquire);
        if let Some(i) = self
            .entries
            .iter()
            .position(|r| r.as_ref().is_some_and(|t| t.sid == sid && t.epoch == epoch))
        {
            return self.entries[i].as_ref().map(Route::Tcp);
        }
        let route = match Route::resolve(session, sid)? {
            Route::Tcp(t) => t,
            Route::Uot(tx) => return Some(Route::Uot(tx)),
        };
        let slot = self.next;
        self.entries[slot] = Some(route);
        self.next = (self.next + 1) % self.entries.len();
        self.entries[slot].as_ref().map(Route::Tcp)
    }
}

#[derive(Default)]
struct TcpTurn {
    frames: usize,
    bytes: usize,
}
impl TcpTurn {
    fn due(&mut self, len: usize, headroom: Option<usize>) -> bool {
        self.frames += 1;
        self.bytes += len;
        // Yield before a busy SID fills its mailbox, not on each overflow.
        const QUANTUM: usize = super::STREAM_QUEUE_CAP / 8;
        let pressure = len >= 1024
            && headroom.is_some_and(|free| {
                free <= QUANTUM
                    || (self.frames >= QUANTUM && free <= super::STREAM_QUEUE_CAP * 3 / 4)
            });
        pressure
            || self.frames >= 128
            || self.bytes >= 1 << 20
            || (self.frames >= 32 && self.bytes < self.frames * 1024)
    }
}

pub(super) async fn session_demux(session: Arc<AnyTlsSession>, read: BoxedReader) {
    let mut read = crate::proxy::packet::frames::mux_reader(read);
    let mut fail_reason: Option<anyhow::Error> = None;
    let mut routes = Routes::default();
    let mut turn = TcpTurn::default();
    let mut grace = UotGrace {
        remaining: UOT_DRAIN_GRACE,
        last_wait_end: None,
    };
    loop {
        read.tcp_header(super::FRAME_HEADER_LEN * MAX_LOAN_FRAMES);
        let (cmd, sid, payload_len) = match read_frame_header(&mut read).await {
            Ok(header) => header,
            Err(e) => {
                debug!("AnyTLS session {} demux read failed: {}", session.seq, e);
                fail_reason = Some(anyhow::Error::new(e).context("demux read failed"));
                break;
            }
        };

        if cmd == CMD_PSH && payload_len != 0 {
            match routes.lookup(&session, sid) {
                Some(Route::Tcp(route)) => {
                    read.tcp_body(payload_len);
                    let (credit, budget_wait) = match session
                        .inbound_payload_budget
                        .acquire(&session, sid, payload_len)
                        .await
                    {
                        Ok(result) => result,
                        Err(e) => {
                            fail_reason = Some(
                                anyhow::Error::new(e).context("inbound payload budget closed"),
                            );
                            break;
                        }
                    };
                    let Some(credit) = credit
                        .filter(|_| budget_wait.is_none() || route.sender(&session).is_some())
                    else {
                        if route.current(&session, sid) {
                            session.end_stream(sid, false);
                        }
                        if let Err(e) = complete_frame_body(
                            budget_wait.is_some(),
                            drain_frame_body(&mut read, payload_len),
                        )
                        .await
                        {
                            fail_reason = Some(anyhow::Error::new(e).context("demux read failed"));
                            break;
                        }
                        session.rx_frame_seq.fetch_add(1, Ordering::Relaxed);
                        drop(budget_wait);
                        continue;
                    };
                    let data = match complete_frame_body(
                        budget_wait.is_some(),
                        read_tcp_body(
                            &mut read,
                            payload_len,
                            route
                                .inbound
                                .upgrade()
                                .map_or(0, |state| state.chunk.load(Ordering::Relaxed)),
                        ),
                    )
                    .await
                    {
                        Ok(data) => data,
                        Err(e) => {
                            fail_reason = Some(anyhow::Error::new(e).context("demux read failed"));
                            break;
                        }
                    };
                    session.rx_frame_seq.fetch_add(1, Ordering::Relaxed);
                    drop(budget_wait);
                    let headroom = session.dispatch_payload(route, data, credit).await;
                    if turn.due(payload_len, headroom) {
                        tokio::task::yield_now().await;
                        turn = TcpTurn::default();
                    }
                }
                Some(Route::Uot(tx)) => {
                    // Don't split a buffered UoT burst at the TCP fairness boundary.
                    turn = TcpTurn::default();
                    let mut wait = None;
                    let admission =
                        reserve_uot(&session, &tx, payload_len, &grace, &mut wait).await;
                    if let Some((deadline, _)) = &wait {
                        grace.finish(*deadline);
                    }
                    let admitted = match admission {
                        Ok(Some(permits))
                            if matches!(session.streams.lock().unwrap().get(&sid),
                            Some(StreamSink::Uot(live)) if live.same_channel(&tx) && !live.is_closed()) =>
                        {
                            Some(permits)
                        }
                        Err(reason) => {
                            warn!(
                                session_seq = session.seq,
                                sid, payload_len, reason, "retiring saturated AnyTLS UoT stream"
                            );
                            None
                        }
                        _ => None,
                    };
                    let result = if let Some((queue, credit)) = admitted {
                        complete_frame_body(wait.is_some(), read_frame_body(&mut read, payload_len))
                            .await
                            .map(|data| {
                                queue.send(StreamEvent::Data(InboundPayload::new(data, credit)))
                            })
                    } else {
                        session.end_uot_stream(sid, true);
                        complete_frame_body(
                            wait.is_some(),
                            drain_frame_body(&mut read, payload_len),
                        )
                        .await
                    };
                    if let Err(e) = result {
                        fail_reason = Some(anyhow::Error::new(e).context("demux read failed"));
                        break;
                    }
                    session.rx_frame_seq.fetch_add(1, Ordering::Relaxed);
                }
                None => {
                    debug!(
                        "AnyTLS session {} PSH for unknown sid={} ({} bytes)",
                        session.seq, sid, payload_len
                    );
                    if let Err(e) = drain_frame_body(&mut read, payload_len).await {
                        fail_reason = Some(anyhow::Error::new(e).context("demux read failed"));
                        break;
                    }
                    session.rx_frame_seq.fetch_add(1, Ordering::Relaxed);
                }
            }

            continue;
        }

        let retain_body = matches!(
            cmd,
            CMD_SYNACK | CMD_ALERT | CMD_SERVER_SETTINGS | CMD_UPDATE_PADDING_SCHEME
        );
        let data = if retain_body {
            match read_frame_body(&mut read, payload_len).await {
                Ok(data) => data,
                Err(e) => {
                    fail_reason = Some(anyhow::Error::new(e).context("demux read failed"));
                    break;
                }
            }
        } else {
            if let Err(e) = drain_frame_body(&mut read, payload_len).await {
                fail_reason = Some(anyhow::Error::new(e).context("demux read failed"));
                break;
            }
            Bytes::new()
        };

        session.rx_frame_seq.fetch_add(1, Ordering::Relaxed);
        match cmd {
            CMD_FIN => session.dispatch_fin(sid).await,
            CMD_SYNACK => {
                session.settle_syn_pending(sid);
                session.observe_synack(sid, data.is_empty());
                if !data.is_empty() {
                    let shown = &data[..data.len().min(MAX_STREAM_ERROR_SOURCE_BYTES)];
                    let suffix = if shown.len() == data.len() {
                        ""
                    } else {
                        " [truncated]"
                    };
                    let message: Arc<str> = Arc::from(format!(
                        "target refused: {}{suffix}",
                        String::from_utf8_lossy(shown)
                    ));
                    debug!(
                        "AnyTLS session {} sid={} remote dial error: {}",
                        session.seq, sid, message
                    );
                    let error = anyhow::Error::msg(message.to_string());
                    let error = if session.tcp_sink_is_live(sid) {
                        anyhow::Error::new(crate::proxy::TargetFailure(error))
                    } else {
                        anyhow::Error::new(crate::proxy::NodeFailure(error))
                    };
                    session
                        .dispatch_error(sid, crate::SharedError::new(error))
                        .await;
                }
            }
            CMD_HEART_REQUEST => {
                if session
                    .enqueue_control(CMD_HEART_RESPONSE, sid, bytes::Bytes::new())
                    .is_err()
                {
                    break;
                }
            }
            CMD_ALERT if !data.is_empty() => {
                let shown = &data[..data.len().min(MAX_STREAM_ERROR_SOURCE_BYTES)];
                let suffix = if shown.len() == data.len() {
                    ""
                } else {
                    " [truncated]"
                };
                let alert = String::from_utf8_lossy(shown);
                warn!(
                    "AnyTLS session {} alert from server: {}{suffix}",
                    session.seq, alert
                );
                // Without a reason the loop ends in `session.close()` and a
                // reader sees clean EOF, which is the one thing the server
                // just said this session is not.
                fail_reason = Some(anyhow::anyhow!("server alert: {alert}{suffix}"));
                break;
            }
            CMD_SERVER_SETTINGS => {
                if let Some(supports_synack) = server_synack_setting(&data) {
                    session
                        .peer_supports_synack
                        .store(supports_synack, Ordering::Release);
                }
            }
            CMD_UPDATE_PADDING_SCHEME if !data.is_empty() => {
                if session.padding_state.update(&data) {
                    debug!(
                        session = session.seq,
                        md5 = %session.padding_state.snapshot().md5,
                        "AnyTLS padding scheme updated"
                    );
                } else {
                    debug!(
                        session = session.seq,
                        "AnyTLS server sent an invalid padding scheme"
                    );
                }
            }
            CMD_WASTE
            | CMD_SETTINGS
            | CMD_HEART_RESPONSE
            | CMD_SYN
            | CMD_PSH
            | CMD_ALERT
            | CMD_UPDATE_PADDING_SCHEME => {}
            other => {
                debug!(
                    "AnyTLS session {} ignoring unknown cmd {}",
                    session.seq, other
                );
            }
        }
    }
    match fail_reason {
        Some(e) => session.fail(e),
        None => session.close(),
    }
}
/// A synchronous loan of credited frames. Drop before parking so the reaper
/// can reclaim the unread suffix.
pub struct Frame<'a> {
    receive: &'a Mutex<TcpReceiveState>,
    data: Option<InboundPayload>,
    pos: usize,
    pending: VecDeque<StreamEvent>,
    offered: usize,
}

impl Frame<'_> {
    /// First contiguous prefix. A striped PSH can have more chunks after it.
    pub fn bytes(&self) -> &[u8] {
        self.data.as_ref().unwrap().data.at(self.pos)
    }

    fn remaining(&self) -> usize {
        self.data.as_ref().unwrap().len() - self.pos
    }

    // Leave terminal events behind the unread prefix for the regular reader.
    fn gather(&mut self, session: &AnyTlsSession, sid: u32, limit: usize) {
        let mut state = self.receive.lock();
        self.pending = std::mem::take(&mut state.pending);
        let mut total = self.remaining();
        let mut moved = false;
        while total < limit && self.offered < MAX_LOAN_FRAMES {
            let next = self.offered - 1;
            if next == self.pending.len() {
                let Ok(event) = state.rx.try_recv() else {
                    break;
                };
                moved = true;
                if self.pending.capacity() == 0 {
                    self.pending.reserve_exact(MAX_LOAN_FRAMES);
                }
                self.pending.push_back(event);
            }
            let StreamEvent::Data(data) = &self.pending[next] else {
                break;
            };
            if total + data.len() > limit {
                break;
            }
            total += data.len();
            self.offered += 1;
        }
        drop(state);
        if moved {
            session.flush_overflow(sid);
        }
    }

    pub fn batch_len(&self) -> usize {
        self.remaining()
            + self
                .pending
                .iter()
                .take(self.offered - 1)
                .map_while(|event| match event {
                    StreamEvent::Data(data) => Some(data.len()),
                    _ => None,
                })
                .sum::<usize>()
    }

    /// Offer only untouched, whole chunks for exchange. Suffixes and
    /// incompatible buffers stay borrowed for the synchronous write.
    pub fn write_batch(&mut self, chunk: usize) -> impl Iterator<Item = TcpChunk<'_>> {
        let mut pos = self.pos;
        self.data
            .iter_mut()
            .chain(self.pending.iter_mut().map_while(|event| match event {
                StreamEvent::Data(data) => Some(data),
                _ => None,
            }))
            .take(self.offered)
            .flat_map(move |payload| {
                let start = std::mem::take(&mut pos);
                // The first PSH can predate the relay hint. Only whole unsliced
                // frame buffers with exact capacity can become a box without realloc.
                if start == 0
                    && let Body::Buffer(buf) = &mut payload.data
                    && buf.len() == chunk
                    && buf.capacity() == chunk
                {
                    let mut parts = std::array::from_fn(|_| Box::<[u8]>::default());
                    parts[0] = Vec::from(std::mem::take(buf)).into_boxed_slice();
                    payload.data = Body::Chunks(parts);
                }
                let (single, parts): (Option<&[u8]>, &mut [Box<[u8]>]) = match &mut payload.data {
                    Body::Chunks(parts) => (None, parts),
                    Body::Buffer(buf) => (Some(&buf[start..]), &mut []),
                    Body::Flat(data) => (Some(&data[start..]), &mut []),
                };
                let mut skip = start;
                single.map(TcpChunk::Borrowed).into_iter().chain(
                    parts
                        .iter_mut()
                        .take_while(|b| !b.is_empty())
                        .filter_map(move |part| {
                            let len = part.len();
                            if skip >= len {
                                skip -= len;
                                return None;
                            }
                            let offset = std::mem::take(&mut skip);
                            Some(if offset == 0 && len == chunk {
                                TcpChunk::Exchange(part, len)
                            } else {
                                TcpChunk::Borrowed(&part[offset..])
                            })
                        }),
                )
            })
    }

    pub fn consume(mut self, mut n: usize) {
        debug_assert!(n <= self.batch_len());
        while n != 0 {
            let left = self.remaining();
            if n < left {
                self.pos += n;
                self.data.as_ref().unwrap().note_progress();
                return;
            }
            n -= left;
            self.data.take().unwrap().consumed();
            self.pos = 0;
            if let Some(StreamEvent::Data(next)) = self
                .pending
                .pop_front_if(|ev| matches!(ev, StreamEvent::Data(_)))
            {
                self.data = Some(next);
            } else {
                assert_eq!(n, 0);
            }
        }
    }
}

// Charge loan metadata to the relay, not the inbound payload budget.
const MAX_LOAN_FRAMES: usize = super::STREAM_QUEUE_CAP / 4;
const _: () = assert!(MAX_LOAN_FRAMES * size_of::<StreamEvent>() <= 4096);
impl Drop for Frame<'_> {
    fn drop(&mut self) {
        if self.data.is_some() || self.pending.capacity() != 0 {
            let mut state = self.receive.lock();
            if !state.was_reset() {
                state.read_buf = self.data.take();
                state.read_pos = self.pos;
                if self.pending.capacity() != 0 {
                    state.pending = std::mem::take(&mut self.pending);
                }
            }
        }
    }
}

impl tokio::io::AsyncRead for AnyTlsStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.as_mut()
            .get_mut()
            .poll_receive(cx, Some(out))
            .map_ok(|_| ())
    }
}

impl AnyTlsStream {
    /// Hint only: a racing or already queued body can always be borrowed.
    pub fn set_tx_chunk_size(&mut self, chunk: usize) {
        if let Some(state) = self.session.tcp_inbound.lock().get(&self.sid)
            && state.receive.as_ptr() == Arc::as_ptr(&self.receive)
        {
            state.chunk.store(chunk, Ordering::Relaxed);
        }
    }

    /// No receive guard crosses a caller's I/O or notification callback.
    pub fn poll_frame(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<Frame<'_>>>> {
        self.poll_receive(cx, None)
    }

    /// Include already queued frames up to `limit` bytes, always offering the first.
    pub fn poll_frame_batch(
        &mut self,
        cx: &mut Context<'_>,
        limit: usize,
    ) -> Poll<io::Result<Option<Frame<'_>>>> {
        let sid = self.sid;
        let session = self.session.clone();
        let Some(mut frame) = ready!(self.poll_frame(cx))? else {
            return Poll::Ready(Ok(None));
        };
        frame.gather(&session, sid, limit);
        Poll::Ready(Ok(Some(frame)))
    }

    fn poll_receive(
        &mut self,
        cx: &mut Context<'_>,
        mut output: Option<&mut tokio::io::ReadBuf<'_>>,
    ) -> Poll<io::Result<Option<Frame<'_>>>> {
        if self.read_eof {
            return Poll::Ready(Ok(None));
        }
        if let Some(e) = self.read_err.take() {
            self.read_eof = true;
            // Deferred errors keep the stream slot through the last buffered byte.
            self._permit.take();
            return Poll::Ready(Err(e));
        }

        let mut receive = self.receive.lock();
        let mut got_any = receive
            .read_buf
            .as_ref()
            .is_some_and(|data| receive.read_pos < data.len());
        loop {
            if let Some(out) = output.as_deref_mut() {
                let n = receive.read_buf.as_ref().map_or(0, |data| {
                    (data.len() - receive.read_pos).min(out.remaining())
                });
                if n > 0 {
                    let data = receive.read_buf.as_ref().expect("read payload present");
                    let mut pos = receive.read_pos;
                    while pos < receive.read_pos + n {
                        let part = data.data.at(pos);
                        let take = part.len().min(receive.read_pos + n - pos);
                        out.put_slice(&part[..take]);
                        pos += take;
                    }
                    if receive.read_pos + n < data.len() {
                        data.note_progress();
                    }
                    receive.read_pos += n;
                }
                if receive
                    .read_buf
                    .as_ref()
                    .is_some_and(|data| receive.read_pos == data.len())
                {
                    receive.read_buf.take().unwrap().consumed();
                    receive.read_pos = 0;
                }
                if out.remaining() == 0 {
                    return Poll::Ready(Ok(None));
                }
            } else if let Some(data) = receive.read_buf.take() {
                let pos = std::mem::take(&mut receive.read_pos);
                if pos < data.len() {
                    return Poll::Ready(Ok(Some(Frame {
                        receive: &self.receive,
                        data: Some(data),
                        pos,
                        pending: Default::default(),
                        offered: 1,
                    })));
                }
                data.consumed();
                got_any = false;
            }
            let next = if let Some(event) = receive.pending.pop_front() {
                Poll::Ready(Some(event))
            } else if got_any {
                match receive.rx.try_recv() {
                    Ok(ev) => Poll::Ready(Some(ev)),
                    Err(tokio::sync::mpsc::error::TryRecvError::Empty) => Poll::Pending,
                    Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => Poll::Ready(None),
                }
            } else {
                receive.rx.poll_recv(cx)
            };

            if matches!(next, Poll::Ready(Some(_))) {
                self.session.flush_overflow(self.sid);
            }
            match next {
                Poll::Ready(Some(StreamEvent::Data(data))) => {
                    receive.read_buf = Some(data);
                    got_any = true;
                }
                Poll::Ready(Some(StreamEvent::Error(e))) => {
                    receive.discard_payloads();
                    let killed = self.session.end_stream(self.sid, true);
                    let err = if killed {
                        io::Error::new(
                            io::ErrorKind::ConnectionReset,
                            crate::fault::LocalRefusal::SlowConsumerHol,
                        )
                    } else {
                        io::Error::new(io::ErrorKind::ConnectionReset, e)
                    };

                    if got_any {
                        self.read_err = Some(err);
                        return Poll::Ready(Ok(None));
                    }
                    self.read_eof = true;
                    self._permit.take();
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Some(StreamEvent::Fin)) => {
                    receive.discard_payloads();
                    let killed = self.session.end_stream(self.sid, false);
                    if killed {
                        let err = io::Error::new(
                            io::ErrorKind::ConnectionReset,
                            crate::fault::LocalRefusal::SlowConsumerHol,
                        );
                        if got_any {
                            self.read_err = Some(err);
                            return Poll::Ready(Ok(None));
                        }
                        self.read_eof = true;
                        self._permit.take();
                        return Poll::Ready(Err(err));
                    }
                    self.read_eof = true;
                    self._permit.take();
                    return Poll::Ready(Ok(None));
                }
                Poll::Ready(None) => {
                    receive.discard_payloads();
                    let killed = self.session.end_stream(self.sid, false);
                    let pending: Option<io::Error> =
                        if let Some(e) = self.session.terminal_error.get() {
                            Some(io::Error::new(io::ErrorKind::ConnectionAborted, e.clone()))
                        } else if receive.was_reset() {
                            Some(io::Error::new(
                                io::ErrorKind::ConnectionReset,
                                crate::fault::LocalRefusal::InboundBudget,
                            ))
                        } else if killed {
                            Some(io::Error::new(
                                io::ErrorKind::ConnectionReset,
                                crate::fault::LocalRefusal::SlowConsumerHol,
                            ))
                        } else {
                            None
                        };
                    if let Some(err) = pending {
                        if got_any {
                            self.read_err = Some(err);
                            return Poll::Ready(Ok(None));
                        }
                        self.read_eof = true;
                        self._permit.take();
                        return Poll::Ready(Err(err));
                    }
                    self.read_eof = true;
                    self._permit.take();
                    return Poll::Ready(Ok(None));
                }
                Poll::Pending => {
                    return if got_any {
                        Poll::Ready(Ok(None))
                    } else {
                        Poll::Pending
                    };
                }
            }
        }
    }
}

#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn buffered_partial_body_still_times_out_after_credit_wait() {
    use tokio::io::AsyncWriteExt;
    let (mut peer, read) = tokio::io::duplex(64);
    let mut reader = crate::proxy::packet::frames::mux_reader(read);
    peer.write_all(&[CMD_PSH, 0, 0, 0, 1, 0, 2, 42])
        .await
        .unwrap();
    let (_, _, len) = read_frame_header(&mut reader).await.unwrap();
    assert_eq!(reader.buffer(), &[42]);
    let start = Instant::now();
    let err = complete_frame_body(true, read_frame_body(&mut reader, len))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    assert_eq!(start.elapsed(), FRAME_BODY_STALL_TIMEOUT);
}

#[cfg(test)]
#[tokio::test]
async fn demux_yields_only_for_tcp_not_buffered_uot() {
    for prefix in [0, 31] {
        let (idle, _peer) = tokio::io::duplex(1);
        let session = AnyTlsSession::establish(
            "burst",
            Box::new(idle),
            Box::new(tokio::io::sink()),
            &[],
            Bytes::new(),
            Arc::new(super::PaddingState::default()),
            InboundPayloadBudget::new(1024),
        )
        .await
        .unwrap();
        session.demux.lock().unwrap().take().unwrap().abort();
        let (uot, packets) = mpsc::channel(64);
        session.register_sink(1, StreamSink::Uot(uot), None);
        let (tcp, rx) = mpsc::channel(64);
        let receive = Arc::new(Mutex::new(TcpReceiveState::new(rx)));
        session.register_sink(2, StreamSink::Tcp(tcp), Some(TcpInbound::new(&receive)));
        let (mut feed, read) = tokio::io::duplex(4096);
        // A UoT burst starts a fresh TCP fairness interval.
        for (sid, count) in [(2, prefix), (1, 48), (2, 33)] {
            for _ in 0..count {
                super::write_frame(&mut feed, CMD_PSH, sid, b"x")
                    .await
                    .unwrap();
            }
        }
        let mut demux = std::pin::pin!(session_demux(session.clone(), Box::new(read)));
        assert!(futures_util::poll!(&mut demux).is_pending());
        assert_eq!(packets.len(), 48);
        assert_eq!(receive.lock().rx.len(), prefix + 32);
        assert!(futures_util::poll!(&mut demux).is_pending());
        assert_eq!(receive.lock().rx.len(), prefix + 33);
        session.close();
    }
}

#[cfg(test)]
#[tokio::test]
async fn routes_are_weak_and_epoch_scoped_for_four_colliding_sids() {
    let (idle, _peer) = tokio::io::duplex(1);
    let session = AnyTlsSession::establish(
        "cache",
        Box::new(idle),
        Box::new(tokio::io::sink()),
        &[],
        Bytes::new(),
        Arc::new(super::PaddingState::default()),
        InboundPayloadBudget::new(4096),
    )
    .await
    .unwrap();
    let register = |sid| {
        let (tx, rx) = mpsc::channel(1);
        let recv = Arc::new(Mutex::new(TcpReceiveState::new(rx)));
        let owner = TcpInbound::new(&recv);
        let weak = Arc::downgrade(&owner);
        session.register_sink(sid, StreamSink::Tcp(tx), Some(owner));
        (recv, weak)
    };
    let ids = [1, 5, 9, 13];
    let receivers = ids.map(register);
    let mut cache = Routes::default();
    for sid in ids {
        assert!(matches!(cache.lookup(&session, sid), Some(Route::Tcp(_))));
    }
    for sid in ids {
        assert!(matches!(cache.lookup(&session, sid), Some(Route::Tcp(_))));
        assert_eq!(cache.next, 0, "a hit cannot rotate or replace a slot");
    }
    let (next, _weak) = register(1);
    assert!(receivers[0].0.lock().rx.is_closed());
    assert!(receivers[0].1.upgrade().is_none());
    let Some(Route::Tcp(route)) = cache.lookup(&session, 1) else {
        panic!()
    };
    assert!(route.current(&session, 1));
    route
        .sender(&session)
        .unwrap()
        .try_send(StreamEvent::Fin)
        .unwrap();
    assert_eq!(next.lock().rx.len(), 1);
    session.end_stream(5, false);
    assert!(cache.lookup(&session, 5).is_none());
    assert!(receivers[1].0.lock().rx.is_closed());
    session.close();
}

#[cfg(test)]
#[test]
fn tcp_turn_yields_on_byte_frame_or_mailbox_pressure() {
    for (bytes, free, frames) in [
        (16384, 64, 64),
        (1024, 64, 128),
        (4096, 48, 8),
        (4096, 32, 8),
        (4096, 16, 8),
        (4096, 1, 1),
    ] {
        let mut turn = TcpTurn::default();
        for n in 1..=256 {
            let due = turn.due(bytes, Some(free));
            assert_eq!(
                due,
                n % frames == 0,
                "frame {n}, {bytes} bytes, {free} free"
            );
            if due {
                turn = TcpTurn::default();
            }
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn empty_tcp_body_leaves_the_next_frame_intact() {
    let mut input = &b"next"[..];
    let body = read_tcp_body(&mut input, 0, 4096).await.unwrap();
    assert!(body.at(0).is_empty());
    assert_eq!(input, b"next");
}

#[cfg(test)]
#[tokio::test]
async fn truncated_tcp_body_reports_the_frame_context() {
    for chunk in [0, 4096] {
        for length in [0, 4096, 8191] {
            let input = vec![1; length];
            let Err(err) = read_tcp_body(&mut input.as_slice(), 8192, chunk).await else {
                panic!("accepted a short frame");
            };
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
            assert_eq!(err.to_string(), "AnyTLS frame body ended early");
        }
    }
}
