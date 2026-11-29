use super::super::direct::{BUFFERS, Buffer, Buffers, READ, Socket, Start, TURN, Turn, WRITE};
use super::*;
use crate::control::netstack::local::DirectReplySink;
use std::collections::VecDeque;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

pub(in crate::control::udp_endpoint) struct DirectUdpFlow {
    context: UdpDriverContext,
    socket: Arc<Socket>,
    waker: Waker,
    ready: Option<oneshot::Sender<()>>,
    start: Option<oneshot::Receiver<UdpDriverStart>>,
    ack: Option<oneshot::Sender<io::Result<()>>>,
    followers: std::vec::IntoIter<QueuedDatagram>,
    prefix: usize,
    first: bool,
    tx: VecDeque<QueuedDatagram>,
    rx: VecDeque<Buffer>,
    sink: DirectReplySink,
    sink_error: Option<io::Error>,
    send_started: Option<Instant>,
    idle: Option<Instant>,
    read_retry: Option<Instant>,
    write_retry: Option<Instant>,
    cleanup: UdpDriverCleanupGuard,
    io: retirement::DriverIoGuard,
    // The pool's join witness is last, after endpoint, sink, and driver retirement guards.
    _owner: Start,
}

impl DirectUdpFlow {
    pub(in crate::control::udp_endpoint) fn memory_bytes() -> usize {
        size_of::<Self>() + TURN * size_of::<QueuedDatagram>() + BUFFERS * size_of::<Buffer>()
    }

    pub(in crate::control::udp_endpoint) fn new(
        launch: DriverLaunch,
        socket: Arc<Socket>,
        owner: Start,
        index: usize,
        waker: Waker,
    ) -> io::Result<Self> {
        let DriverLaunch {
            pool,
            key,
            generation,
            decision_token,
            ready_tx,
            start_rx,
            first_ack_tx,
            mut context,
        } = launch;
        context.client_addr = source::normalize_socket_addr(context.client_addr);
        context.client_dst = source::normalize_socket_addr(context.client_dst);
        let ReplySocketFd::Packet(sender) = &context.reply_socket.socket else {
            return Err(io::Error::other("Direct queue requires a packet sink"));
        };
        let sink = DirectReplySink::new(sender, context.client_addr, index)?;
        let io = context.endpoint.retirement.0.start_driver();
        let cleanup = UdpDriverCleanupGuard::new(
            pool,
            key,
            generation,
            decision_token,
            context.endpoint.clone(),
        );
        Ok(Self {
            context,
            socket,
            waker,
            ready: Some(ready_tx),
            start: Some(start_rx),
            ack: Some(first_ack_tx),
            followers: Vec::new().into_iter(),
            prefix: 0,
            first: true,
            tx: VecDeque::with_capacity(TURN),
            rx: VecDeque::with_capacity(BUFFERS),
            sink,
            sink_error: None,
            send_started: None,
            idle: None,
            read_retry: None,
            write_retry: None,
            cleanup,
            io,
            _owner: owner,
        })
    }

    pub(in crate::control::udp_endpoint) fn deadline(&self) -> Option<Instant> {
        [
            self.idle,
            self.send_started.map(|at| at + TRANSPORT_SEND_TIMEOUT),
            self.write_retry,
            self.read_retry,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    pub(in crate::control::udp_endpoint) fn recycle(&mut self, buffers: &mut Buffers) {
        buffers.waiting.retain(|w| !w.will_wake(&self.waker));
        for cell in self.rx.drain(..) {
            buffers.recycle(cell);
        }
    }

    fn collect(&mut self, now: i64) -> io::Result<()> {
        if !self.sink.pending() {
            return Ok(());
        }
        let mut sizes = [0; TURN];
        let batch = self
            .sink
            .collect(&mut Context::from_waker(&self.waker), &mut sizes);
        for &size in &sizes[..batch.accepted] {
            self.delivered(size, now);
        }
        if let Some(error) = batch.error {
            return Err(self.context.endpoint.delivery_error(error));
        }
        Ok(())
    }

    fn delivered(&self, size: usize, now: i64) {
        let c = &self.context;
        c.endpoint
            .delivered(size, &c.alive_set, &c.stats, &c.outbound_tracker, now);
    }

    pub(in crate::control::udp_endpoint) fn cancel(&mut self) {
        let _ = self.collect(monotonic_nanos());
        let endpoint = &self.context.endpoint;
        endpoint.kill(true);
        endpoint.native.finish(UdpTerminal::IntentionalRetirement);
        if let Some(ack) = self.ack.take() {
            let _ = ack.send(Err(retired_send(
                endpoint.packet_source(),
                "capture owner closed",
            )));
        }
        self.io.completed = !self.socket.aborted();
    }

    pub(in crate::control::udp_endpoint) fn service(
        &mut self,
        buffers: &mut Buffers,
        turn: &mut Turn,
    ) -> bool {
        if self.socket.stopped() || self.context.endpoint.retired() {
            self.cancel();
            return false;
        }
        let result = self.step(buffers, turn);
        if matches!(result, Ok(false)) {
            self.io.completed = true;
            return false;
        }
        if let Err(error) = result {
            let mut result = finish_driver(
                &self.context.endpoint,
                &self.context.alive_set,
                self.context.health_family,
                Err(error),
            );
            self.cleanup.set_outcome(result.outcome);
            if let Some(ack) = self.ack.take() {
                let _ = ack.send(
                    result
                        .result
                        .as_mut()
                        .map(|_| ())
                        .map_err(duplicate_send_error),
                );
            }
            self.io.completed = true;
            return false;
        }
        true
    }

    fn step(&mut self, buffers: &mut Buffers, turn: &mut Turn) -> io::Result<bool> {
        if let Some(ready) = self.ready.take() {
            let _ = ready.send(());
        }
        if let Some(start) = &mut self.start {
            let Poll::Ready(initial) = Pin::new(start).poll(&mut Context::from_waker(&self.waker))
            else {
                return Ok(true);
            };
            let Ok(initial) = initial else {
                return Ok(false);
            };
            self.prefix = 1 + initial.followers.len();
            self.tx.push_back(initial.first);
            self.followers = initial.followers.into_iter();
            self.start = None;
        }
        if self.ack.is_none() {
            self.receive(buffers, turn)?;
        }
        self.transmit(turn)?;
        Ok(true)
    }

    fn transmitted(&mut self, now: Instant) {
        self.send_started = None;
        self.first = false;
        if self.prefix != 0 {
            self.prefix -= 1;
            if self.prefix == 0 {
                if let Some(ack) = self.ack.take() {
                    let _ = ack.send(Ok(()));
                }
                self.idle = Some(now + REPLY_IDLE_TIMEOUT);
                self.socket.wake();
            }
        }
    }

    fn transmit(&mut self, turn: &mut Turn) -> io::Result<()> {
        loop {
            if self.tx.is_empty() {
                if let Some(packet) = self.followers.next() {
                    self.tx.push_back(packet);
                } else {
                    let mut cx = Context::from_waker(&self.waker);
                    match self.context.queue_rx.poll_recv(&mut cx) {
                        Poll::Ready(Some(packet)) => self.tx.push_back(packet),
                        Poll::Ready(None) => {
                            return Err(io::Error::new(
                                io::ErrorKind::Interrupted,
                                "UDP endpoint queue closed",
                            ));
                        }
                        Poll::Pending => return Ok(()),
                    }
                }
            }
            let packet = &self.tx[0];
            if turn.packets == 0 || turn.bytes < packet.data.len() {
                self.socket.wake();
                return Ok(());
            }
            let c = &self.context;
            if self.send_started.is_none() {
                if let Err(failure) = prepare_send(
                    &c.endpoint,
                    &c.stats,
                    packet,
                    self.first,
                    (turn.ns / 1_000_000) as u32,
                ) {
                    if self.first || !matches!(failure, PacketSendFailure::Congestion(_)) {
                        return Err(failure.into_io_error());
                    }
                    turn.packets -= 1;
                    self.tx.pop_front();
                    self.transmitted(turn.now);
                    continue;
                }
                self.send_started = Some(turn.now);
            }
            let result = if self
                .send_started
                .is_some_and(|at| turn.now >= at + TRANSPORT_SEND_TIMEOUT)
            {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "UDP PacketTransport send timed out",
                ))
            } else {
                if self.write_retry.is_some_and(|at| turn.now < at)
                    || !self.socket.interested(WRITE)
                {
                    return Ok(());
                }
                self.write_retry = None;
                if c.endpoint.dead.load(Ordering::Acquire) {
                    return Err(io::ErrorKind::ConnectionAborted.into());
                }
                self.socket
                    .fd()
                    .send_to(&packet.data, self.socket.destination())
            };
            turn.packets -= 1;
            let result = match result {
                Ok(n) if n == packet.data.len() => {
                    turn.bytes -= n;
                    accepted_send(&c.endpoint, n);
                    Ok(None)
                }
                Ok(_) => Err(PacketSendFailure::Transport(io::Error::other(
                    "short Direct UDP send",
                ))),
                Err(error) => match self.socket.retry(error, WRITE, turn.now) {
                    Ok(at) => {
                        self.write_retry = at;
                        return Ok(());
                    }
                    Err(e) => Err(classify_send_error(&c.endpoint, e)),
                },
            };
            let settled = settle_send(
                &c.endpoint,
                &c.stats,
                &c.outbound_tracker,
                packet.data.len(),
                self.first,
                self.send_started.filter(|_| self.first),
                result,
                turn.ns,
            );
            if let Err(failure) = settled
                && (self.first || !matches!(failure, PacketSendFailure::Congestion(_)))
            {
                return Err(failure.into_io_error());
            }
            self.tx.pop_front();
            self.transmitted(turn.now);
        }
    }

    fn receive(&mut self, buffers: &mut Buffers, turn: &mut Turn) -> io::Result<()> {
        let pending = self.sink.pending();
        self.collect(turn.ns)?;
        if self.sink.pending() {
            return Ok(());
        }
        if let Some(error) = self.sink_error.take() {
            return Err(error);
        }
        if pending {
            self.idle = Some(turn.now + REPLY_IDLE_TIMEOUT);
        }
        if self.rx.is_empty()
            && self.socket.interested(READ)
            && self.read_retry.is_none_or(|at| turn.now >= at)
        {
            self.read_retry = None;
            for _ in 0..BUFFERS {
                if turn.packets == 0 || turn.bytes < budget::RECEIVE_BYTES {
                    self.socket.wake();
                    break;
                }
                let Some(mut buf) = buffers.free.pop() else {
                    if self.rx.is_empty()
                        && !buffers.waiting.iter().any(|w| w.will_wake(&self.waker))
                    {
                        buffers.waiting.push(self.waker.clone());
                    }
                    break;
                };
                turn.packets -= 1;
                match self.socket.fd().recv_from(&mut buf.data) {
                    Ok((n, peer)) => {
                        turn.bytes -= n;
                        self.idle = Some(turn.now + REPLY_IDLE_TIMEOUT);
                        buf.peer = source::normalize_socket_addr(peer);
                        buf.len = n;
                        match self.context.endpoint.accept_reply(
                            buf.peer,
                            self.context.client_addr,
                            self.context.client_dst,
                        ) {
                            Ok(Some(_)) => self.rx.push_back(buf),
                            Ok(None) => buffers.recycle(buf),
                            Err(error) => {
                                buffers.recycle(buf);
                                return Err(error);
                            }
                        }
                    }
                    Err(error) => {
                        buffers.recycle(buf);
                        self.read_retry = self.socket.retry(error, READ, turn.now)?;
                        break;
                    }
                }
            }
            if self.socket.interested(READ)
                && self.read_retry.is_none()
                && (!self.rx.is_empty() || !buffers.free.is_empty())
            {
                self.socket.wake();
            }
        }
        if !self.rx.is_empty() {
            let batch = self.sink.submit(
                self.rx.iter().map(|b| &b.data[..b.len]),
                &mut Context::from_waker(&self.waker),
            );
            for i in 0..batch.consumed {
                let b = self.rx.pop_front().expect("accepted receive prefix");
                if i < batch.accepted {
                    self.delivered(b.len, turn.ns);
                }
                buffers.recycle(b);
            }
            if let Some(error) = batch.error {
                self.sink_error = Some(self.context.endpoint.delivery_error(error));
            }
            if self.sink.pending() || !self.rx.is_empty() {
                self.idle = None;
            }
            if !self.sink.pending() {
                if let Some(error) = self.sink_error.take() {
                    return Err(error);
                }
                if self.rx.is_empty() {
                    self.idle = Some(turn.now + REPLY_IDLE_TIMEOUT);
                    self.socket.wake();
                }
            }
        }
        if self.idle.is_some_and(|at| turn.now >= at) {
            return Err(io::Error::new(io::ErrorKind::TimedOut, ReplyIdleTimeout));
        }
        Ok(())
    }
}
