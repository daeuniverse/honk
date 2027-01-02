//! One epoll slot owns the association; producers only enqueue newly attached views.
use super::super::direct::{Buffers, CTRL, Drive, READ, ReactorFlow, Start, Turn, WRITE, Watch};
use super::local_view::LocalView;
use super::*;
use honk_io::{
    BackendKind,
    udp::{Buffer, MAX_RECEIVE, MAX_SEND as TURN},
};
use honk_outbound::proxy::{LocalDatagramPort, NativeUdpSource};
use source::{ReplyId, SourceReplyTarget::Flow};
use std::{collections::VecDeque, ops::Range, task::Waker};
use tokio::sync::OwnedMutexGuard;

pub(in crate::control::udp_endpoint) struct Inbox {
    pub waker: Waker,
    pub peer: SocketAddr,
    pending: Mutex<Option<VecDeque<Box<LocalSourceView>>>>,
}
impl Inbox {
    pub(in crate::control::udp_endpoint) fn new(waker: Waker, peer: SocketAddr) -> Self {
        Self {
            waker,
            peer,
            pending: Mutex::new(Some(VecDeque::new())),
        }
    }
    pub(super) fn push(&self, launch: DriverLaunch) -> io::Result<()> {
        let mut pending = self.pending.lock();
        let queue = pending.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
        let pool = &launch.pool;
        let oom = io::ErrorKind::OutOfMemory;
        let budget = pool.memory_budget.as_ref().ok_or(oom)?;
        let bytes = size_of::<LocalSourceView>()
            + TURN * size_of::<QueuedDatagram>()
            + 4 * size_of::<Box<LocalSourceView>>();
        let memory = reserve_with_cap(budget, pool.live_cap.as_ref(), bytes).ok_or(oom)?;

        let (view, ready_tx) = LocalView::new(launch, memory);
        queue.push_back(Box::new(LocalSourceView { view, due: None }));
        drop(pending);
        let _ = ready_tx.send(());
        self.waker.wake_by_ref();
        Ok(())
    }
}
struct LocalSourceView {
    view: LocalView<MemoryCharge>,
    due: Option<Instant>,
}
fn trim(views: &mut VecDeque<Box<LocalSourceView>>) {
    if views.capacity() > 4 + 4 * views.len() {
        views.shrink_to(4);
    }
    #[cfg(test)]
    assert!(views.capacity() <= 4 + 4 * views.len());
}
// The returned view still pays for its slot until the deque has shrunk.
fn pop(queue: &mut VecDeque<Box<LocalSourceView>>) -> Option<Box<LocalSourceView>> {
    let view = queue.pop_front()?;
    trim(queue);
    Some(view)
}
impl LocalSourceView {
    fn idle_due(&self) -> Option<Instant> {
        let c = &self.view.context;
        let stamp = c.endpoint.reply_stamp.load(Ordering::Acquire);
        if stamp == 0 {
            self.view.idle
        } else {
            c.endpoint
                .source_view()
                .reply_due(stamp, ReplyIdle::window(c.bare_idle, true))
                .map(Into::into)
        }
    }
    fn deadline(&self) -> Option<Instant> {
        self.idle_due().into_iter().chain(self.due).min()
    }
    fn expire(&mut self, turn: &Turn, source: &mut LocalProxySource) -> io::Result<()> {
        let now = turn.now;
        let ep = &self.view.context.endpoint;
        if ep.retired() {
            return Err(retired_send(ep.packet_source(), "UDP view retired"));
        }
        if self.idle_due().is_some_and(|d| now >= d) {
            return Err(io::Error::new(io::ErrorKind::TimedOut, ReplyIdleTimeout));
        }
        let id = ep.source_view().id();
        let admitted = source.head.admitted && source.head.id == id;
        let v = &mut self.view;
        if self.due.is_some_and(|deadline| now >= deadline) {
            self.settle(now, source, Err(io::ErrorKind::TimedOut.into()))?;
        } else if (v.started.is_none() || matches!(source.socket, LocalIo::Bridge(_)) && !admitted)
            && let Poll::Ready(start) = v.start(&source.waker)
        {
            start?;
            let ms = (turn.ns / 1_000_000) as u32;
            v.load(&source.waker)?;
            while !v.tx.is_empty() && v.tx[0].expired_at(ms, QUEUED_PACKET_MAX_AGE) {
                let c = &v.context;
                let e = prepare_send(&c.endpoint, &c.stats, &v.tx[0], v.first, ms).unwrap_err();
                if v.first {
                    return Err(e.into_io_error());
                }
                source.release(id);
                v.tx.pop_front();
                if v.tx.is_empty() {
                    self.due = None;
                }
                v.transmitted(1, now, &source.waker);
                source.waker.wake_by_ref();
            }
        }
        Ok(())
    }
    fn step(
        &mut self,
        source: &mut LocalProxySource,
        drive: &mut Drive<'_>,
        turn: &mut Turn,
    ) -> io::Result<()> {
        let v = &mut self.view;
        if self.due.is_some_and(|d| d <= turn.now)
            || v.tx.is_empty()
            || !v.prepare(&source.waker, turn)?
        {
            return Ok(());
        }
        let first = v.first;
        let bridge = matches!(source.socket, LocalIo::Bridge(_));
        let width = if bridge { 16 } else { TURN };
        let limit = if first { 1 } else { turn.packets.min(width) };
        if !bridge || self.due.is_none() {
            v.fill(limit)
        }
        let ep = &v.context.endpoint;
        self.due
            .get_or_insert_with(|| turn.now + ep.send_timeout().max(Duration::from_millis(1)));
        let view = ep.source_view();
        if !source.watch.interested(WRITE) || source.write_retry.is_some() {
            return Ok(());
        }
        let head = &mut source.head;
        if bridge {
            if head.id != 0 && head.id != view.id() {
                return Ok(());
            }
            head.id = view.id();
            let gate = &view.owner.send_gate;
            if head.gate.is_none() && head.wait.is_none() {
                head.gate = gate.clone().try_lock_owned().ok();
            }
            if head.gate.is_none() {
                let mut cx = std::task::Context::from_waker(&source.waker);
                let lock = || Box::pin(gate.clone().lock_owned()) as _;
                let wait = head.wait.get_or_insert_with(lock);
                let Poll::Ready(grant) = wait.as_mut().poll(&mut cx) else {
                    return Ok(());
                };
                head.gate = Some(grant);
                head.wait = None;
            }
        }
        let sent = {
            let mut parts = [&[][..]; TURN];
            let mut count = 0;
            let limit = if head.attempt.is_some() { 1 } else { limit };
            for payload in v.parts(limit, turn) {
                parts[count] = payload;
                count += 1;
            }
            let _gate = ep.send_gate.lock();
            if ep.retired() {
                return Err(retired_send(ep.packet_source(), "UDP view retired"));
            }
            let epoch = ep.evidence.as_ref().filter(|_| first && !head.admitted);
            if !bridge && epoch.is_some_and(|e| !e.current()) {
                return Err(PacketRejection::Cancelled.into());
            }
            let at = ep.record_send_start().then(Instant::now);
            let domain = view.target_domain.as_deref();
            let parts = &parts[..count];
            let result = match &mut source.socket {
                LocalIo::Native(n) => n.send(view.target, domain, parts),
                LocalIo::Bridge(p) => {
                    head.attempt.get_or_insert_with(|| p.attempt());
                    let live = || view.owner.is_ready() && !ep.dead.load(Ordering::Acquire);
                    let current = || epoch.is_none_or(|e| e.current());
                    let guard = epoch.map(|_| &current as _);
                    let limit = (turn.packets, turn.bytes);
                    let r = p.send(view.target, domain, parts, &live, guard, limit);
                    let (frames, wire) = p.take_work();
                    turn.packets -= frames;
                    turn.bytes -= wire;
                    if frames != 0 {
                        view.owner.uplink_stall.admitted();
                    }
                    head.admitted = p.admitted();
                    let Poll::Ready(result) = r else {
                        return Ok(());
                    };
                    result
                }
            };
            match result {
                Ok(n) => {
                    view.note_sent();
                    drive.sent_established |= !first;
                    if !bridge {
                        turn.packets -= n;
                        turn.bytes -= parts[..n].iter().map(|p| p.len()).sum::<usize>();
                    }
                    Ok((n, at))
                }
                Err(_) if source.draining() => return Ok(()),
                Err(e) if bridge => Err(e),
                Err(e) => match source.watch.retry(e, WRITE, turn.now) {
                    Ok(retry) => {
                        source.write_retry = retry;
                        return Ok(());
                    }
                    Err(error) => Err(error),
                },
            }
        };
        turn.packets -= usize::from(sent.is_err());
        self.settle(turn.now, source, Ok(sent))
    }
    fn settle(
        &mut self,
        now: Instant,
        source: &mut LocalProxySource,
        sent: io::Result<io::Result<(usize, Option<Instant>)>>,
    ) -> io::Result<()> {
        let c = &self.view.context;
        let first = self.view.first;
        let head = source.release(c.endpoint.source_view().id());
        let waker = &source.waker;
        let count = self.view.tx.len();
        let tx = ViewTx {
            endpoint: &c.endpoint,
            stats: &c.stats,
            tracker: &c.outbound_tracker,
            bare_idle: c.bare_idle,
            timer: (),
        };
        if let Err(failure) = tx.settle(
            Prefix::Burst(&mut self.view.tx, c.bare_idle.is_none()),
            self.view.started.filter(|_| first),
            head.attempt,
            Some(&AtomicBool::new(head.admitted)),
            sent,
        ) {
            if first {
                return Err(failure.into_io_error());
            }
            failure.follower(matches!(source.socket, LocalIo::Native(_)))?;
        }
        let v = &mut self.view;
        v.transmitted(count - v.tx.len(), now, waker);
        if v.tx.is_empty() || matches!(source.socket, LocalIo::Native(_)) {
            self.due = None;
        }
        if first || v.load(waker)? {
            waker.wake_by_ref();
        }
        Ok(())
    }
}

pub(in crate::control::udp_endpoint) enum LocalIo {
    Native(Box<NativeUdpSource>),
    Bridge(Box<LocalDatagramPort>),
}
#[derive(Default)]
struct PendingHead {
    id: u64,
    wait: Option<std::pin::Pin<Box<dyn Future<Output = OwnedMutexGuard<()>> + Send>>>,
    gate: Option<OwnedMutexGuard<()>>,
    attempt: Option<QuicSendAttempt<'static>>,
    admitted: bool,
}
type Decoded = (Range<usize>, SocketAddr, ReplyId, bytes::Bytes, u64);
pub(in crate::control::udp_endpoint) struct LocalProxySource {
    socket: LocalIo,
    head: PendingHead,
    width: budget::ReceiveSlots,
    views: VecDeque<Box<LocalSourceView>>,
    rx: VecDeque<Buffer>,
    decoded: VecDeque<Option<Decoded>>,
    rx_error: Option<io::Error>,
    rx_seq: u64,
    delivery: Option<source::DeliveryRun>,
    idle: Option<Instant>,
    read_retry: Option<Instant>,
    write_retry: Option<Instant>,
    lease: source::SourceReplyLease,
    waker: Waker,
    watch: Watch,
    _start: Start,
}
impl LocalProxySource {
    fn draining(&self) -> bool {
        matches!(&self.socket, LocalIo::Bridge(p) if p.closed())
            && self.lease.owner.sent.load(Ordering::Acquire)
    }
    fn release(&mut self, id: u64) -> PendingHead {
        if id != 0
            && self.head.id == id
            && let LocalIo::Bridge(p) = &mut self.socket
        {
            p.cancel();
            self.waker.wake_by_ref();
            return std::mem::take(&mut self.head);
        }
        PendingHead::default()
    }
    pub(in crate::control::udp_endpoint) fn memory_bytes() -> usize {
        size_of::<Self>()
            + size_of::<NativeUdpSource>()
            + 8 * size_of::<Box<LocalSourceView>>()
            + MAX_RECEIVE * size_of::<Buffer>()
            + TURN * size_of::<Option<Decoded>>()
    }
    pub(in crate::control::udp_endpoint) fn launch(
        local: &mut Option<(LocalIo, Watch, Start)>,
        pool: &Arc<UdpEndpointPool>,
        owner: &Arc<source::SourceOwner>,
    ) -> io::Result<()> {
        let Some((socket, watch, _)) = local else {
            return Ok(());
        };
        if let LocalIo::Native(s) = socket {
            let _ = BackendKind::Epoll.enable_gro(s.socket());
        }
        watch.signal.clone().install(|| {
            let (socket, watch, start) = local.take().unwrap();
            Box::new(Self {
                socket,
                head: Default::default(),
                width: Default::default(),
                views: VecDeque::new(),
                rx: VecDeque::with_capacity(MAX_RECEIVE),
                decoded: VecDeque::with_capacity(TURN),
                rx_error: None,
                rx_seq: 0,
                delivery: None,
                idle: None,
                read_retry: None,
                write_retry: None,
                lease: source::SourceReplyLease {
                    pool: pool.clone(),
                    owner: owner.clone(),
                },
                waker: watch.waker(),
                watch,
                _start: start,
            })
        })
    }
    fn advance(&mut self, buffers: &mut Buffers) -> usize {
        let d = self.decoded.pop_front();
        if self.rx.is_empty() {
            return d.flatten().unwrap().3.len();
        }
        let len = self.rx[0].next_len();
        if self.rx[0].advance() {
            buffers.recycle(self.rx.pop_front().unwrap());
        }
        len
    }
    fn receive(&mut self, drive: &mut Drive<'_>, turn: &mut Turn) -> io::Result<()> {
        let buffers = &mut drive.buffers;
        if let Some(run) = &self.delivery {
            let (_, peer, target, _, seq) = self.decoded[0].as_ref().unwrap();
            let timeout = turn.now >= run.deadline;
            if self.lease.discard_run((*peer, *seq), target, timeout) {
                let n = run.remaining;
                self.delivery = None;
                for _ in 0..n {
                    self.advance(buffers);
                }
            }
        }
        let lease = &self.lease;
        let owner = &lease.owner;
        let identify = |p, s| lease.pool.reply_id(owner, p, s, |ep| ep.source_view().id());
        if let LocalIo::Bridge(port) = &self.socket
            && self.decoded.is_empty()
        {
            for _ in 0..self.width.funded_slots() {
                match port.pop() {
                    Ok(Some((data, p, seq))) => self.decoded.push_back(Some((
                        0..data.len(),
                        p,
                        identify(p, seq),
                        data,
                        seq,
                    ))),
                    Ok(None) => break,
                    Err(e) => {
                        self.rx_error = Some(e);
                        break;
                    }
                }
            }
            let (pool, n) = (&lease.pool, self.decoded.len());
            let bare = pool.bare_idle.is_some();
            if let Some(n) = self
                .width
                .after_receive(pool, port.transport(), n, bare, || port.backlog())
            {
                owner.set_receive_slots(n)
            }
        }
        if let LocalIo::Native(socket) = &self.socket
            && self.rx.is_empty()
            && self.watch.interested(READ)
            && self.read_retry.is_none()
        {
            // Snapshot before the syscall: undecoded GRO tails cannot belong to later views.
            self.rx_seq = self.lease.owner.binding_seq.load(Ordering::Acquire);
            self.watch
                .prefetch(buffers, turn, &mut self.read_retry, &mut self.rx, |free| {
                    BackendKind::Epoll.receive(socket.socket(), free)
                })?;
        }

        // Carry ranges, not copied plaintext. A blocked suffix must never be decrypted twice
        // or redirected to a replacement view at the same tuple.
        let share = 1 + usize::from(self.views.iter().any(|v| v.view.pending()));
        let (mut left, mut bytes) = (turn.packets / share, turn.bytes / share);
        if self.decoded.is_empty()
            && self.rx_error.is_none()
            && let LocalIo::Native(socket) = &self.socket
        {
            let mut decode = socket.decoder();
            let valid = self.rx.iter_mut().take_while(|b| b.invalid.is_none());
            let mut available = bytes;
            for wire in valid.flat_map(Buffer::segments_mut).take(left) {
                if wire.len() > available {
                    break;
                }
                available -= wire.len();
                let packet = decode(wire);
                let Ok(packet) = packet else {
                    self.rx_error = packet.err();
                    break;
                };
                let seq = self.rx_seq;
                self.decoded.push_back(
                    packet.map(|(r, p)| (r, p, identify(p, seq), bytes::Bytes::new(), seq)),
                );
            }
        }
        while left > 0
            && self
                .rx
                .front()
                .map_or(!self.decoded.is_empty(), |b| b.next_len() <= bytes)
        {
            let mut n = 1;
            if let Some(Some((_, peer, target, _, seq))) = self.decoded.front() {
                let mut parts = [&[][..]; TURN];
                let mut count = 0;
                let mut available = bytes;
                let mut wires = self.rx.iter().flat_map(Buffer::segments);
                let run = self.delivery.as_ref();
                let cap = run.map_or(left, |r| left.min(r.remaining));
                for item in self.decoded.iter().take(cap) {
                    let Some((range, p, next, data, _)) = item else {
                        break;
                    };
                    let wire = wires.next().unwrap_or(data);
                    if wire.len() > available
                        || peer != p
                        || (count != 0 && !matches!((target, next), (Flow(a), Flow(b)) if a == b))
                    {
                        break;
                    }
                    available -= wire.len();
                    parts[count] = &wire[range.clone()];
                    count += 1;
                }
                if count == 0 {
                    break;
                }
                let (used, observed) = self.lease.publish(
                    (*peer, *seq),
                    target,
                    &parts[..count],
                    (drive.tun_reply.as_mut().expect("TUN owner"), &self.waker),
                    &mut self.delivery,
                    turn.now,
                );
                if observed && self.idle.is_some() {
                    self.idle = Some(turn.now + REPLY_IDLE_TIMEOUT);
                }
                if used == 0 {
                    return Ok(());
                }
                n = used;
            } else if self.decoded.is_empty() && self.rx[0].invalid.is_none() {
                break;
            }
            left -= n;
            turn.packets -= n;
            for _ in 0..n {
                let len = self.advance(buffers);
                bytes -= len;
                turn.bytes -= len;
            }
        }
        if self.decoded.is_empty() {
            self.rx_error.take().map_or(Ok(()), Err)?;
        }
        let more = match &self.socket {
            LocalIo::Native(_) => !self.rx.is_empty() || self.watch.interested(READ),
            LocalIo::Bridge(p) => !self.decoded.is_empty() || p.backlog(),
        };
        if more {
            self.watch.wake();
        }
        Ok(())
    }
}
impl Drop for LocalProxySource {
    fn drop(&mut self) {
        self.cancel();
    }
}
impl ReactorFlow for LocalProxySource {
    fn dirty(&mut self) -> Option<Arc<honk_io::reactor::ReactorWake>> {
        match &mut self.socket {
            LocalIo::Bridge(p) => p.dirty(),
            _ => None,
        }
    }
    fn deadline(&self) -> Option<Instant> {
        let delivery = self.delivery.as_ref().map(|r| r.deadline);
        if self.draining() {
            return delivery;
        }
        [self.idle, self.read_retry, self.write_retry, delivery]
            .into_iter()
            .flatten()
            .chain(self.views.iter().filter_map(|v| v.deadline()))
            .min()
    }
    fn recycle(&mut self, buffers: &mut Buffers) {
        buffers.waiting.retain(|w| !w.will_wake(&self.waker));
        for b in self.rx.drain(..) {
            buffers.recycle(b);
        }
        self.cancel();
    }
    fn cancel(&mut self) {
        self.release(self.head.id);
        self.delivery = None;
        let owner = &self.lease.owner;
        let inbox = owner.inbox().unwrap();
        let mut pending = inbox.pending.lock().take().unwrap_or_default();
        owner.start_retiring(SourceRetirement::Neutral(ScoreOutcome::Cancelled));
        while let Some(mut v) = pop(&mut self.views).or_else(|| pop(&mut pending)) {
            let ep = &v.view.context.endpoint;
            ep.kill(true);
            let error = retired_send(ep.packet_source(), "UDP source retired");
            v.view.finish(error, self.watch.aborted());
        }
    }
    fn service(&mut self, drive: &mut Drive<'_>, turn: &mut Turn) -> bool {
        if self.watch.stopped() || !self.lease.owner.is_ready() {
            return false;
        }
        // Only the RX pump knows when the last legal reply precedes sticky EOF.
        if self.draining() {
            self.release(self.head.id);
            return self
                .receive(drive, turn)
                .inspect_err(|e| self.lease.owner.fail(e))
                .is_ok();
        }
        if self.watch.interested(CTRL)
            && let LocalIo::Native(s) = &self.socket
            && let Err(e) = s.check_control()
            && let Err(e) = self.watch.retry(e, CTRL, turn.now)
        {
            self.lease.owner.fail(&e);
            return false;
        }
        if self.idle.is_some_and(|d| d <= turn.now) {
            self.lease.owner.idle_expired();
            return false;
        }
        self.write_retry = self.write_retry.filter(|&d| d > turn.now);
        self.read_retry = self.read_retry.filter(|&d| d > turn.now);
        let inbox = self.lease.owner.inbox().unwrap();
        if let Some(queue) = inbox.pending.lock().as_mut() {
            self.views.append(queue);
            trim(queue);
        }
        // Settle all prior deadlines before RX can refresh an idle stamp or spend this turn.
        for _ in 0..self.views.len() {
            let mut v = pop(&mut self.views).unwrap();
            match v.expire(turn, self) {
                Ok(()) => self.views.push_back(v),
                Err(e) => {
                    self.release(v.view.context.endpoint.source_view().id());
                    v.view.finish(e, false)
                }
            }
        }
        let owner = &self.lease.owner;
        if owner.is_ready() && owner.sent.load(Ordering::Acquire) {
            if self.lease.pool.bare_idle.is_none() {
                self.idle.get_or_insert(turn.now + REPLY_IDLE_TIMEOUT);
            }
            if let Err(e) = self.receive(drive, turn) {
                self.lease.owner.fail(&e);
                return false;
            }
        }
        for _ in 0..self.views.len() {
            let mut v = pop(&mut self.views).unwrap();
            match v.step(self, drive, turn) {
                Ok(()) => self.views.push_back(v),
                Err(e) => {
                    self.release(v.view.context.endpoint.source_view().id());
                    v.view.finish(e, false)
                }
            }
            if turn.packets == 0 || turn.bytes < budget::RECEIVE_BYTES {
                self.watch.wake();
                break;
            }
        }
        self.lease.owner.is_ready()
    }
}
