//! Queue ownership and admission shared by Direct sockets and native source views.
use super::super::direct::Turn;
use super::*;
use honk_io::udp::MAX_SEND;
use std::{
    collections::VecDeque,
    pin::Pin,
    task::{Context, Waker},
};

pub(super) struct LocalView<M> {
    pub context: UdpDriverContext,
    start: Option<oneshot::Receiver<UdpDriverStart>>,
    pub ack: Option<oneshot::Sender<io::Result<()>>>,
    followers: std::vec::IntoIter<QueuedDatagram>,
    prefix: usize,
    pub first: bool,
    pub tx: VecDeque<QueuedDatagram>,
    pub started: Option<Instant>,
    pub idle: Option<Instant>,
    cleanup: UdpDriverCleanupGuard,
    pub io: retirement::DriverIoGuard,
    _memory: M,
}

impl<M> LocalView<M> {
    pub fn new(launch: DriverLaunch, memory: M) -> (Self, oneshot::Sender<()>) {
        let context = launch.context;
        let io = context.endpoint.retirement.0.start_driver();
        let cleanup = UdpDriverCleanupGuard::new(
            launch.pool,
            launch.key,
            launch.generation,
            launch.decision_token,
            context.endpoint.clone(),
        );
        let view = Self {
            context,
            start: Some(launch.start_rx),
            ack: Some(launch.first_ack_tx),
            followers: Default::default(),
            prefix: 0,
            first: true,
            tx: VecDeque::with_capacity(MAX_SEND),
            started: None,
            idle: None,
            cleanup,
            io,
            _memory: memory,
        };
        (view, launch.ready_tx)
    }

    pub fn start(&mut self, waker: &Waker) -> Poll<io::Result<()>> {
        if let Some(start) = &mut self.start {
            let initial = std::task::ready!(Pin::new(start).poll(&mut Context::from_waker(waker)))
                .map_err(|_| io::ErrorKind::Interrupted)?;
            self.prefix = 1 + initial.followers.len();
            self.tx.push_back(initial.first);
            self.followers = initial.followers.into_iter();
            self.start = None;
        }
        Poll::Ready(Ok(()))
    }

    pub fn pending(&self) -> bool {
        self.start.is_some()
            || !self.tx.is_empty()
            || self.followers.len() != 0
            || !self.context.queue_rx.is_empty()
    }

    pub fn load(&mut self, waker: &Waker) -> io::Result<bool> {
        if self.tx.is_empty() {
            let rx = &mut self.context.queue_rx;
            let mut cx = Context::from_waker(waker);
            match self.followers.next() {
                Some(p) => self.tx.push_back(p),
                None => match rx.poll_recv(&mut cx) {
                    Poll::Ready(p) => self.tx.push_back(p.ok_or(io::ErrorKind::Interrupted)?),
                    Poll::Pending => return Ok(false),
                },
            }
        }
        Ok(true)
    }

    pub fn prepare(&mut self, waker: &Waker, turn: &mut Turn) -> io::Result<bool> {
        while self.load(waker)? {
            let c = &self.context;
            let packet = &self.tx[0];
            if turn.packets == 0 || turn.bytes < packet.data.len() {
                waker.wake_by_ref();
                return Ok(false);
            }
            if self.started.is_none() {
                let now = (turn.ns / 1_000_000) as u32;
                if let Err(failure) = prepare_send(&c.endpoint, &c.stats, packet, self.first, now) {
                    if self.first || !matches!(failure, PacketSendFailure::Congestion(_)) {
                        return Err(failure.into_io_error());
                    }
                    turn.packets -= 1;
                    self.tx.pop_front();
                    self.transmitted(1, turn.now, waker);
                    continue;
                }
                self.started = Some(turn.now);
            }
            return Ok(true);
        }
        Ok(false)
    }

    pub fn fill(&mut self, limit: usize) {
        let rx = &mut self.context.queue_rx;
        let queued = std::iter::from_fn(|| rx.try_recv().ok());
        let room = limit.saturating_sub(self.tx.len());
        self.tx
            .extend(self.followers.by_ref().chain(queued).take(room));
    }

    // Only followers can expire. The admitted head is governed by the send deadline.
    pub fn parts(&self, limit: usize, turn: &Turn) -> impl Iterator<Item = &[u8]> {
        let mut bytes = 0;
        let now = (turn.ns / 1_000_000) as u32;
        let head = self.tx.iter().take(limit);
        head.enumerate().map_while(move |(i, p)| {
            bytes += p.data.len();
            (bytes <= turn.bytes && (i == 0 || !p.expired_at(now, QUEUED_PACKET_MAX_AGE)))
                .then_some(&p.data[..])
        })
    }

    pub fn transmitted(&mut self, n: usize, now: Instant, waker: &Waker) {
        self.started = None;
        self.first = false;
        self.prefix = self.prefix.saturating_sub(n);
        if self.prefix == 0
            && let Some(ack) = self.ack.take()
        {
            self.idle = Some(now + ReplyIdle::window(self.context.bare_idle, false));
            let _ = ack.send(Ok(()));
            waker.wake_by_ref();
        }
    }

    pub fn finish(&mut self, error: io::Error, aborted: bool) {
        let c = &self.context;
        let result = finish_driver(&c.endpoint, &c.alive_set, c.health_family, Err(error));
        self.cleanup.set_outcome(result.outcome);
        if let Some(ack) = self.ack.take() {
            let _ = ack.send(result.result);
        }
        self.io.completed = !aborted;
    }
}
