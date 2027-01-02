//! One epoll slot owns the association; producers only enqueue newly attached views.
use super::super::direct::{Buffers, CTRL, Drive, READ, ReactorFlow, Start, Turn, WRITE, Watch};
use super::local_view::LocalView;
use super::*;
use honk_io::{
    BackendKind,
    udp::{Buffer, MAX_RECEIVE, MAX_SEND as TURN},
};
use honk_outbound::proxy::NativeUdpSource;
use source::{ReplyId, SourceReplyTarget::Flow};
use std::{collections::VecDeque, ops::Range, task::Waker};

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
        queue.push_back(Box::new(view));
        drop(pending);
        let _ = ready_tx.send(());
        self.waker.wake_by_ref();
        Ok(())
    }
}
type LocalSourceView = LocalView<MemoryCharge>;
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
        let c = &self.context;
        let stamp = c.endpoint.reply_stamp.load(Ordering::Acquire);
        if stamp == 0 {
            self.idle
        } else {
            self.context
                .endpoint
                .source_view()
                .reply_due(stamp, ReplyIdle::window(c.bare_idle, true))
                .map(Into::into)
        }
    }
    fn send_due(&self) -> Option<Instant> {
        self.started.map(|s| s + TRANSPORT_SEND_TIMEOUT)
    }
    fn deadline(&self) -> Option<Instant> {
        self.idle_due().into_iter().chain(self.send_due()).min()
    }
    fn expire(&mut self, turn: &Turn, waker: &Waker) -> io::Result<()> {
        let now = turn.now;
        let ep = &self.context.endpoint;
        if ep.retired() {
            return Err(retired_send(ep.packet_source(), "UDP view retired"));
        }
        if self.idle_due().is_some_and(|d| now >= d) {
            return Err(io::Error::new(io::ErrorKind::TimedOut, ReplyIdleTimeout));
        }
        if self.send_due().is_some_and(|deadline| now >= deadline) {
            self.settle(now, waker, Err(io::ErrorKind::TimedOut.into()))?;
        } else if self.started.is_none()
            && let Poll::Ready(start) = self.start(waker)
        {
            start?;
            let ms = (turn.ns / 1_000_000) as u32;
            if self.load(waker)? && self.tx[0].expired_at(ms, QUEUED_PACKET_MAX_AGE) {
                let c = &self.context;
                let e =
                    prepare_send(&c.endpoint, &c.stats, &self.tx[0], self.first, ms).unwrap_err();
                if self.first {
                    return Err(e.into_io_error());
                }
                self.tx.pop_front();
                self.transmitted(1, now, waker);
                waker.wake_by_ref();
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
        if self.tx.is_empty() || !self.prepare(&source.waker, turn)? {
            return Ok(());
        }
        let first = self.first;
        let limit = if first { 1 } else { turn.packets };
        self.fill(limit);
        let ep = &self.context.endpoint;
        let view = ep.source_view();
        if !source.watch.interested(WRITE) || source.write_retry.is_some() {
            return Ok(());
        }
        let sent = {
            let mut parts = [&[][..]; TURN];
            let mut count = 0;
            for payload in self.parts(limit, turn) {
                parts[count] = payload;
                count += 1;
            }
            let _gate = ep.send_gate.lock();
            if ep.retired() {
                return Err(retired_send(ep.packet_source(), "UDP view retired"));
            }
            if first && ep.evidence.as_ref().is_some_and(|e| !e.current()) {
                return Err(PacketRejection::Cancelled.into());
            }
            let at = ep.record_send_start().then(Instant::now);
            let domain = view.target_domain.as_deref();
            match source.socket.send(view.target, domain, &parts[..count]) {
                Ok(n) => {
                    view.note_sent();
                    drive.sent_established |= !first;
                    turn.bytes -= parts[..n].iter().map(|p| p.len()).sum::<usize>();
                    Ok((n, at))
                }
                Err(e) => match source.watch.retry(e, WRITE, turn.now) {
                    Ok(retry) => {
                        source.write_retry = retry;
                        return Ok(());
                    }
                    Err(error) => Err(error),
                },
            }
        };
        turn.packets -= sent.as_ref().map_or(1, |r| r.0);
        self.settle(turn.now, &source.waker, Ok(sent))
    }
    fn settle(
        &mut self,
        now: Instant,
        waker: &Waker,
        sent: io::Result<io::Result<(usize, Option<Instant>)>>,
    ) -> io::Result<()> {
        let c = &self.context;
        let first = self.first;
        let count = self.tx.len();
        let tx = ViewTx {
            endpoint: &c.endpoint,
            stats: &c.stats,
            tracker: &c.outbound_tracker,
            bare_idle: c.bare_idle,
            timer: (),
        };
        if let Err(failure) = tx.settle(
            Prefix::Burst(&mut self.tx, c.bare_idle.is_none()),
            self.started.filter(|_| first),
            None,
            Some(&AtomicBool::new(false)),
            sent,
        ) {
            if first {
                return Err(failure.into_io_error());
            }
            failure.follower(true)?;
        }
        self.transmitted(count - self.tx.len(), now, waker);
        if first || self.load(waker)? {
            waker.wake_by_ref();
        }
        Ok(())
    }
}

type Decoded = (Range<usize>, SocketAddr, ReplyId);
pub(in crate::control::udp_endpoint) struct LocalProxySource {
    socket: Box<NativeUdpSource>,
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
    pub(in crate::control::udp_endpoint) fn memory_bytes() -> usize {
        size_of::<Self>()
            + size_of::<NativeUdpSource>()
            + 8 * size_of::<Box<LocalSourceView>>()
            + MAX_RECEIVE * size_of::<Buffer>()
            + TURN * size_of::<Option<Decoded>>()
    }
    pub(in crate::control::udp_endpoint) fn launch(
        (socket, watch, start): (Box<NativeUdpSource>, Watch, Start),
        pool: &Arc<UdpEndpointPool>,
        owner: &Arc<source::SourceOwner>,
    ) -> io::Result<()> {
        let _ = BackendKind::Epoll.enable_gro(socket.socket());
        watch.signal.clone().install(|| {
            Box::new(Self {
                socket,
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
        self.decoded.pop_front();
        let len = self.rx[0].next_len();
        if self.rx[0].advance() {
            buffers.recycle(self.rx.pop_front().unwrap());
        }
        len
    }
    fn receive(&mut self, drive: &mut Drive<'_>, turn: &mut Turn) -> io::Result<()> {
        let buffers = &mut drive.buffers;
        if let Some(run) = &self.delivery {
            let (_, peer, target) = self.decoded[0].as_ref().unwrap();
            let timeout = turn.now >= run.deadline;
            if self.lease.discard_run(*peer, target, timeout) {
                let n = run.remaining;
                self.delivery = None;
                for _ in 0..n {
                    self.advance(buffers);
                }
            }
        }
        if self.rx.is_empty() && self.watch.interested(READ) && self.read_retry.is_none() {
            // Snapshot before the syscall: undecoded GRO tails cannot belong to later views.
            self.rx_seq = self.lease.owner.binding_seq.load(Ordering::Acquire);
            self.watch
                .prefetch(buffers, turn, &mut self.read_retry, &mut self.rx, |free| {
                    BackendKind::Epoll.receive(self.socket.socket(), free)
                })?;
        }
        if self.rx.is_empty() {
            return Ok(());
        }
        // Carry ranges, not copied plaintext. A blocked suffix must never be decrypted twice
        // or redirected to a replacement view at the same tuple.
        let share = 1 + usize::from(self.views.iter().any(|v| v.pending()));
        let (mut left, mut bytes) = (turn.packets / share, turn.bytes / share);
        if self.decoded.is_empty() && self.rx_error.is_none() {
            let mut decode = self.socket.decoder();
            let valid = self.rx.iter_mut().take_while(|b| b.invalid.is_none());
            let mut available = bytes;
            for wire in valid.flat_map(Buffer::segments_mut).take(left) {
                if wire.len() > available {
                    break;
                }
                available -= wire.len();
                let lease = &self.lease;
                let packet = decode(wire);
                let Ok(packet) = packet else {
                    self.rx_error = packet.err();
                    break;
                };
                let target = |(r, p)| {
                    (
                        r,
                        p,
                        lease
                            .pool
                            .reply_id(&lease.owner, p, self.rx_seq, |ep| ep.source_view().id()),
                    )
                };
                self.decoded.push_back(packet.map(target));
            }
        }
        while left > 0 && self.rx.front().is_some_and(|b| b.next_len() <= bytes) {
            let mut n = 1;
            if let Some(Some((_, peer, target))) = self.decoded.front() {
                let mut parts = [&[][..]; TURN];
                let mut count = 0;
                let mut available = bytes;
                let wires = self.rx.iter().flat_map(Buffer::segments);
                let run = self.delivery.as_ref();
                let cap = run.map_or(left, |r| left.min(r.remaining));
                for (wire, item) in wires.zip(&self.decoded).take(cap) {
                    let Some((range, p, next)) = item else { break };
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
                let (used, observed) = self.lease.publish(
                    *peer,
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
        if !self.rx.is_empty() || self.watch.interested(READ) {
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
    fn deadline(&self) -> Option<Instant> {
        let delivery = self.delivery.as_ref().map(|r| r.deadline);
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
        self.delivery = None;
        let owner = &self.lease.owner;
        let inbox = owner.inbox().unwrap();
        let mut pending = inbox.pending.lock().take().unwrap_or_default();
        owner.start_retiring(SourceRetirement::Neutral(ScoreOutcome::Cancelled));
        while let Some(mut v) = pop(&mut self.views).or_else(|| pop(&mut pending)) {
            let ep = &v.context.endpoint;
            ep.kill(true);
            let error = retired_send(ep.packet_source(), "UDP source retired");
            v.finish(error, self.watch.aborted());
        }
    }
    fn service(&mut self, drive: &mut Drive<'_>, turn: &mut Turn) -> bool {
        if self.watch.stopped() || !self.lease.owner.is_ready() {
            return false;
        }
        if self.watch.interested(CTRL)
            && let Err(e) = self.socket.check_control()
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
            match v.expire(turn, &self.waker) {
                Ok(()) => self.views.push_back(v),
                Err(e) => v.finish(e, false),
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
                Err(e) => v.finish(e, false),
            }
            if turn.packets == 0 || turn.bytes < budget::RECEIVE_BYTES {
                self.watch.wake();
                break;
            }
        }
        self.lease.owner.is_ready()
    }
}
