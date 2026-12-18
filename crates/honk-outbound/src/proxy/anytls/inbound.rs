//! Pool-wide payload ownership, frame demultiplexing, and TCP stream reads.

use std::future::Future;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Weak};

use bytes::Bytes;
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
    delivery: Mutex<()>,
    retention: Mutex<RetentionState>,
    receive: Weak<Mutex<TcpReceiveState>>,
}

impl TcpInbound {
    pub(super) fn new(receive: &Arc<Mutex<TcpReceiveState>>) -> Arc<Self> {
        Arc::new(Self {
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

    fn release(&self, bytes: usize) {
        let mut state = self.retention.lock();
        assert!(state.bytes >= bytes, "AnyTLS inbound retention underflow");
        state.bytes -= bytes;
        if state.bytes == 0 {
            state.last_progress_at = None;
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
    reset: bool,
}

impl TcpReceiveState {
    pub(super) fn new(rx: mpsc::Receiver<StreamEvent>) -> Self {
        Self {
            rx,
            read_buf: None,
            read_pos: 0,
            reset: false,
        }
    }
    pub(super) fn discard_payloads(&mut self) {
        self.rx.close();
        self.read_buf = None;
        self.read_pos = 0;
        while self.rx.try_recv().is_ok() {}
    }

    pub(super) fn was_reset(&self) -> bool {
        self.reset
    }
}

pub(super) struct InboundPayload {
    data: Bytes,
    credit: Option<OwnedSemaphorePermit>,
    retention: Option<Arc<TcpInbound>>,
}

impl std::fmt::Debug for InboundPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InboundPayload")
            .field("len", &self.data.len())
            .finish()
    }
}

impl InboundPayload {
    pub(super) fn new(data: Bytes, credit: OwnedSemaphorePermit) -> Self {
        debug_assert_eq!(data.len(), credit.num_permits());
        Self {
            data,
            credit: Some(credit),
            retention: None,
        }
    }

    pub(super) fn for_tcp(
        data: Bytes,
        credit: OwnedSemaphorePermit,
        retention: Arc<TcpInbound>,
    ) -> Self {
        retention.retain(data.len());
        Self {
            data,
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

    pub(super) fn note_progress(&self) {
        if let Some(retention) = &self.retention {
            retention.note_progress();
        }
    }

    pub(super) fn into_parts(mut self) -> (Bytes, OwnedSemaphorePermit) {
        debug_assert!(self.retention.is_none());
        let data = std::mem::take(&mut self.data);
        let credit = self.credit.take().expect("inbound payload owns credit");
        (data, credit)
    }
}

impl Drop for InboundPayload {
    fn drop(&mut self) {
        if let Some(retention) = &self.retention {
            retention.release(self.data.len());
        }
    }
}

impl std::ops::Deref for InboundPayload {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.data
    }
}

#[cfg(test)]
impl PartialEq<Vec<u8>> for InboundPayload {
    fn eq(&self, other: &Vec<u8>) -> bool {
        self.data.as_ref() == other.as_slice()
    }
}

/// Peer silence mid-frame after a budget wait. Independent of the overflow
/// reap grace: that one is tuned for reader progress, this one for a peer
/// that stops sending a frame body it announced.
const FRAME_BODY_STALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

async fn complete_frame_body<T>(
    budget_waited: bool,
    body: impl Future<Output = std::io::Result<T>>,
) -> std::io::Result<T> {
    if !budget_waited {
        return body.await;
    }
    tokio::time::timeout(FRAME_BODY_STALL_TIMEOUT, body)
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "AnyTLS frame body stalled after inbound budget wait",
            )
        })?
}

// One deadline for both constraints on this PSH. No timer or budget epoch
// on a ready frame. A stalled sid must not block the carrier indefinitely.
const UOT_DRAIN_GRACE: std::time::Duration = std::time::Duration::from_millis(100);

async fn reserve_uot<'a>(
    session: &Arc<AnyTlsSession>,
    tx: &'a mpsc::Sender<StreamEvent>,
    len: usize,
    wait: &mut Option<(Instant, BudgetWait)>,
) -> Result<Option<(mpsc::Permit<'a, StreamEvent>, OwnedSemaphorePermit)>, &'static str> {
    let mut deadline = || {
        wait.get_or_insert_with(|| (Instant::now() + UOT_DRAIN_GRACE, BudgetWait::new(session)))
            .0
    };
    let queue = match tx.try_reserve() {
        Ok(q) => q,
        Err(mpsc::error::TrySendError::Closed(_)) => return Ok(None),
        Err(mpsc::error::TrySendError::Full(_)) => {
            match tokio::time::timeout_at(deadline(), tx.reserve()).await {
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
            tokio::time::timeout_at(deadline(), acquire)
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

pub(super) enum Route {
    Tcp(TcpRoute),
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

pub(super) async fn session_demux(session: Arc<AnyTlsSession>, read: BoxedReader) {
    let mut read = crate::proxy::packet::frames::mux_reader(read);
    let mut fail_reason: Option<anyhow::Error> = None;
    let mut cached: Option<Route> = None;
    let mut tcp_frames = 0;
    loop {
        let (cmd, sid, payload_len) = match read_frame_header(&mut read).await {
            Ok(header) => header,
            Err(e) => {
                debug!("AnyTLS session {} demux read failed: {}", session.seq, e);
                fail_reason = Some(anyhow::Error::new(e).context("demux read failed"));
                break;
            }
        };

        if !matches!(&cached, Some(Route::Tcp(route)) if cmd == CMD_PSH && route.current(&session, sid))
        {
            cached = None;
        }
        if cmd == CMD_PSH && payload_len != 0 {
            if cached.is_none() {
                cached = Route::resolve(&session, sid);
            }
            match &cached {
                Some(Route::Tcp(route)) => {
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
                        read_frame_body(&mut read, payload_len),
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
                    session.dispatch_payload(route, data, credit).await;
                    tcp_frames += 1;
                    if tcp_frames == 32 {
                        tokio::task::yield_now().await;
                        tcp_frames = 0;
                    }
                }
                Some(Route::Uot(tx)) => {
                    // Don't split a buffered UoT burst at the TCP fairness boundary.
                    tcp_frames = 0;
                    let mut wait = None;
                    let admission = reserve_uot(&session, tx, payload_len, &mut wait).await;
                    let admitted = match admission {
                        Ok(Some(permits))
                            if matches!(session.streams.lock().unwrap().get(&sid),
                            Some(StreamSink::Uot(live)) if live.same_channel(tx) && !live.is_closed()) =>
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
            if matches!(cached, Some(Route::Uot(_))) {
                cached = None;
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
impl tokio::io::AsyncRead for AnyTlsStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        out: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.as_mut().get_mut();
        if this.read_eof {
            return std::task::Poll::Ready(Ok(()));
        }
        if let Some(e) = this.read_err.take() {
            this.read_eof = true;
            // The branch that deferred this error kept the slot so the
            // already-read bytes could be delivered; delivering the error
            // ends the stream, so release it here as the immediate paths do.
            this._permit.take();
            return std::task::Poll::Ready(Err(e));
        }

        let mut receive = this.receive.lock();
        let mut got_any = receive
            .read_buf
            .as_ref()
            .is_some_and(|data| receive.read_pos < data.len());
        loop {
            let n = receive.read_buf.as_ref().map_or(0, |data| {
                (data.len() - receive.read_pos).min(out.remaining())
            });
            if n > 0 {
                let data = receive.read_buf.as_ref().expect("read payload present");
                out.put_slice(&data[receive.read_pos..receive.read_pos + n]);
                data.note_progress();
                receive.read_pos += n;
            }
            if receive
                .read_buf
                .as_ref()
                .is_some_and(|data| receive.read_pos == data.len())
            {
                receive.read_buf = None;
                receive.read_pos = 0;
            }
            if out.remaining() == 0 {
                return std::task::Poll::Ready(Ok(()));
            }

            let next = if got_any {
                match receive.rx.try_recv() {
                    Ok(ev) => std::task::Poll::Ready(Some(ev)),
                    Err(tokio::sync::mpsc::error::TryRecvError::Empty) => std::task::Poll::Pending,
                    Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                        std::task::Poll::Ready(None)
                    }
                }
            } else {
                receive.rx.poll_recv(cx)
            };

            if matches!(next, std::task::Poll::Ready(Some(_))) {
                this.session.flush_overflow(this.sid);
            }
            match next {
                std::task::Poll::Ready(Some(StreamEvent::Data(data))) => {
                    receive.read_buf = Some(data);
                    got_any = true;
                }
                std::task::Poll::Ready(Some(StreamEvent::Error(e))) => {
                    receive.discard_payloads();
                    let killed = this.session.end_stream(this.sid, true);
                    let err = if killed {
                        std::io::Error::new(
                            std::io::ErrorKind::ConnectionReset,
                            crate::fault::LocalRefusal::SlowConsumerHol,
                        )
                    } else {
                        std::io::Error::new(std::io::ErrorKind::ConnectionReset, e)
                    };

                    if got_any {
                        this.read_err = Some(err);
                        return std::task::Poll::Ready(Ok(()));
                    }
                    this.read_eof = true;
                    this._permit.take();
                    return std::task::Poll::Ready(Err(err));
                }
                std::task::Poll::Ready(Some(StreamEvent::Fin)) => {
                    receive.discard_payloads();
                    let killed = this.session.end_stream(this.sid, false);
                    if killed {
                        let err = std::io::Error::new(
                            std::io::ErrorKind::ConnectionReset,
                            crate::fault::LocalRefusal::SlowConsumerHol,
                        );
                        if got_any {
                            this.read_err = Some(err);
                            return std::task::Poll::Ready(Ok(()));
                        }
                        this.read_eof = true;
                        this._permit.take();
                        return std::task::Poll::Ready(Err(err));
                    }
                    this.read_eof = true;
                    this._permit.take();
                    return std::task::Poll::Ready(Ok(()));
                }
                std::task::Poll::Ready(None) => {
                    receive.discard_payloads();
                    let killed = this.session.end_stream(this.sid, false);
                    let pending: Option<std::io::Error> =
                        if let Some(e) = this.session.terminal_error.get() {
                            Some(std::io::Error::new(
                                std::io::ErrorKind::ConnectionAborted,
                                e.clone(),
                            ))
                        } else if receive.was_reset() {
                            Some(std::io::Error::new(
                                std::io::ErrorKind::ConnectionReset,
                                crate::fault::LocalRefusal::InboundBudget,
                            ))
                        } else if killed {
                            Some(std::io::Error::new(
                                std::io::ErrorKind::ConnectionReset,
                                crate::fault::LocalRefusal::SlowConsumerHol,
                            ))
                        } else {
                            None
                        };
                    if let Some(err) = pending {
                        if got_any {
                            this.read_err = Some(err);
                            return std::task::Poll::Ready(Ok(()));
                        }
                        this.read_eof = true;
                        this._permit.take();
                        return std::task::Poll::Ready(Err(err));
                    }
                    this.read_eof = true;
                    this._permit.take();
                    return std::task::Poll::Ready(Ok(()));
                }
                std::task::Poll::Pending => {
                    return if got_any {
                        std::task::Poll::Ready(Ok(()))
                    } else {
                        std::task::Poll::Pending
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
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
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
