use super::super::direct::{Buffers, Drive, READ, Socket, Start, Turn, WRITE};
use super::*;
use crate::control::netstack::direct_reply::DirectReplySink;
use honk_io::udp::{Buffer, MAX_SEND as TURN};
use std::collections::VecDeque;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

mod mmsg;
#[cfg(target_os = "linux")]
mod uring;

enum Submission {
    Complete(usize, usize),
    #[cfg(target_os = "linux")]
    Pending(usize, usize),
}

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
    single_head: bool,
    rx_first: bool,
    gso: bool,
    rx: VecDeque<Buffer>,
    sink: DirectReplySink,
    sink_error: Option<io::Error>,
    send_started: Option<Instant>,
    idle: Option<Instant>,
    delivery: Option<Delivery>,
    read_retry: Option<Instant>,
    write_retry: Option<Instant>,
    cleanup: UdpDriverCleanupGuard,
    io: retirement::DriverIoGuard,
    // The pool's join witness is last, after endpoint, sink, and driver retirement guards.
    _owner: Start,
}

impl DirectUdpFlow {
    pub(in crate::control::udp_endpoint) fn memory_bytes(rx_buffers: usize) -> usize {
        size_of::<Self>() + TURN * size_of::<QueuedDatagram>() + rx_buffers * size_of::<Buffer>()
    }

    pub(in crate::control::udp_endpoint) fn new(
        launch: DriverLaunch,
        socket: Arc<Socket>,
        owner: Start,
        index: usize,
        waker: Waker,
        rx_buffers: usize,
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
            single_head: false,
            rx_first: true,
            gso: true,
            rx: VecDeque::with_capacity(rx_buffers),
            sink,
            sink_error: None,
            send_started: None,
            idle: None,
            delivery: None,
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
        if batch.accepted != 0 {
            self.delivered_batch(batch.accepted, sizes[..batch.accepted].iter().sum(), now);
        }
        if let Some(error) = batch.error {
            return Err(self.context.endpoint.delivery_error(error));
        }
        Ok(())
    }

    fn delivered_batch(&self, count: usize, bytes: usize, now: i64) {
        let c = &self.context;
        c.endpoint.delivered_batch(
            count,
            bytes,
            &c.alive_set,
            &c.stats,
            &c.outbound_tracker,
            now,
        );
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
        drive: &mut Drive<'_>,
        turn: &mut Turn,
    ) -> bool {
        #[cfg(target_os = "linux")]
        let receipt = drive
            .native
            .as_deref_mut()
            .map_or(Ok(None), |n| self.ring_before(n, turn, drive.counts));
        #[cfg(not(target_os = "linux"))]
        let receipt: io::Result<Option<bool>> = Ok(None);
        let result = match receipt {
            Ok(Some(running)) => return running,
            Err(error) => Err(error),
            Ok(None) => {
                if self.socket.stopped() || self.context.endpoint.retired() {
                    self.cancel();
                    return false;
                }
                self.step(drive, turn)
            }
        };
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

    fn step(&mut self, drive: &mut Drive<'_>, turn: &mut Turn) -> io::Result<bool> {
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
        // A partial TUN submission retains only the uncommitted suffix. Do
        // not offer it again if credit and the bare deadline wake together.
        if self.context.bare_idle.is_some() && self.idle.is_some_and(|at| turn.now >= at) {
            return Err(io::Error::new(io::ErrorKind::TimedOut, ReplyIdleTimeout));
        }
        if self.ack.is_none() {
            let has_tx = !self.tx.is_empty()
                || self.followers.len() != 0
                || !self.context.queue_rx.is_empty();
            if !has_tx {
                self.receive(drive, turn)?;
            } else if turn.packets >= 2 {
                let packets = turn.packets / 2;
                // The ring has already selected these replies. Don't split a
                // ready USO prefix again just because an earlier flow ran.
                #[cfg(target_os = "linux")]
                let packets = if drive.native.is_some() && drive.tun_reply.is_some() {
                    (turn.packets - 1).min(TURN / 2)
                } else {
                    packets
                };
                let bytes = (turn.bytes / 2).max(budget::RECEIVE_BYTES.min(turn.bytes));
                let mut rx = Turn {
                    packets,
                    bytes,
                    ..*turn
                };
                self.receive(drive, &mut rx)?;
                turn.packets -= packets - rx.packets;
                turn.bytes -= bytes - rx.bytes;
            } else {
                self.rx_first = !self.rx_first;
                if self.rx_first {
                    self.receive(drive, turn)?;
                } else {
                    self.transmit(drive, turn)?;
                    self.receive(drive, turn)?;
                    return Ok(true);
                }
            }
        }
        self.transmit(drive, turn)?;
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
                self.idle = Some(now + ReplyIdle::window(self.context.bare_idle, false));
                self.socket.wake();
            }
        }
    }

    fn transmit(&mut self, drive: &mut Drive<'_>, turn: &mut Turn) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        if drive
            .native
            .as_deref_mut()
            .is_some_and(|r| r.entry(&self.socket).offered != 0 || !r.send_drained(&self.socket))
        {
            return Ok(());
        }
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
                self.send_batch(drive, turn)
            };
            drive.sent_established |= self.ack.is_none() && result.is_ok();
            match result {
                Ok(Submission::Complete(sent, offered)) => {
                    turn.packets -= sent;
                    turn.bytes -= self.confirm(sent, offered, turn);
                }
                #[cfg(target_os = "linux")]
                Ok(Submission::Pending(n, bytes)) => {
                    turn.packets -= n;
                    turn.bytes -= bytes;
                    return Ok(());
                }
                Err(error) => {
                    turn.packets -= 1;
                    if !self.send_failed(error, turn)? {
                        return Ok(());
                    }
                }
            }
        }
    }

    fn confirm(&mut self, sent: usize, offered: usize, turn: &Turn) -> usize {
        self.single_head = sent < offered;
        let mut bytes = 0;
        for _ in 0..sent {
            let packet = self.tx.pop_front().expect("submitted prefix");
            let length = packet.data.len();
            bytes += length;
            let c = &self.context;
            accepted_send(&c.endpoint);
            settle_send(
                &c.endpoint,
                &c.stats,
                &c.outbound_tracker,
                length,
                self.first,
                self.send_started.filter(|_| self.first),
                Ok(None),
                turn.ns,
                c.bare_idle.is_none(),
            )
            .expect("successful socket submission");
            self.transmitted(turn.now);
        }
        bytes
    }

    fn report_physical_send(&self, error: &io::Error) {
        if let Some(fact) = honk_outbound::socket_error::PhysicalSocketError::from_syscall(
            self.socket.target().ip(),
            error,
        ) {
            self.context.stats.report_physical_failure(fact);
        }
    }

    fn send_failed(&mut self, error: io::Error, turn: &Turn) -> io::Result<bool> {
        let error = match self.socket.retry(error, WRITE, turn.now) {
            Ok(at) => {
                self.write_retry = at;
                return Ok(false);
            }
            Err(e) => e,
        };
        let c = &self.context;
        let failure = settle_send(
            &c.endpoint,
            &c.stats,
            &c.outbound_tracker,
            self.tx[0].data.len(),
            self.first,
            self.send_started.filter(|_| self.first),
            Err(classify_send_error(&c.endpoint, error)),
            turn.ns,
            c.bare_idle.is_none(),
        )
        .unwrap_err();
        if self.first || !matches!(failure, PacketSendFailure::Congestion(_)) {
            return Err(failure.into_io_error());
        }
        self.tx.pop_front();
        self.single_head = false;
        self.transmitted(turn.now);
        Ok(true)
    }

    #[cfg(test)]
    pub(in crate::control::udp_endpoint) fn stage_received(
        &mut self,
        cells: impl IntoIterator<Item = Buffer>,
    ) {
        self.rx.extend(cells);
    }

    fn receive(&mut self, drive: &mut Drive<'_>, turn: &mut Turn) -> io::Result<()> {
        let pending = self.sink.pending();
        self.collect(turn.ns)?;
        if self.sink.pending() {
            return Ok(());
        }
        if let Some(error) = self.sink_error.take() {
            return Err(error);
        }
        if pending {
            // Only physical output has asynchronous publication receipts.
            self.idle = Some(turn.now + REPLY_IDLE_TIMEOUT);
        }
        loop {
            if self.context.bare_idle.is_some() && self.delivery.is_none() {
                self.delivery = Some(self.context.endpoint.begin_delivery()?);
            }
            self.read_batch(drive, turn)?;
            if self.rx.is_empty() {
                self.delivery = None;
                break;
            }
            if turn.packets == 0 || turn.bytes == 0 {
                self.socket.wake();
                return Ok(());
            }
            let buffers = &mut *drive.buffers;
            while self.rx.front().is_some_and(|b| b.invalid.is_some()) {
                let size = self.rx[0].next_len().min(budget::RECEIVE_BYTES);
                if turn.packets == 0 || size > turn.bytes {
                    self.socket.wake();
                    return Ok(());
                }
                turn.packets -= 1;
                turn.bytes -= size;
                if self.rx[0].advance() {
                    buffers.recycle(self.rx.pop_front().unwrap());
                }
            }
            if self.rx.is_empty() {
                if self.context.bare_idle.is_none() {
                    self.idle = Some(turn.now + REPLY_IDLE_TIMEOUT);
                }
                continue;
            }
            let mut slices = [&[][..]; TURN];
            let (mut count, mut bytes) = (0, 0);
            for data in self
                .rx
                .iter()
                .take_while(|b| b.invalid.is_none())
                .flat_map(Buffer::segments)
                .take(turn.packets)
            {
                if bytes + data.len() > turn.bytes {
                    break;
                }
                bytes += data.len();
                slices[count] = data;
                count += 1;
            }
            if count == 0 {
                self.socket.wake();
                return Ok(());
            }
            let batch = self.sink.submit(
                &slices[..count],
                &mut Context::from_waker(&self.waker),
                drive.tun_reply.as_mut(),
            );
            if batch.accepted != 0 {
                let accepted_bytes = if batch.accepted == count {
                    bytes
                } else {
                    slices[..batch.accepted].iter().map(|data| data.len()).sum()
                };
                self.delivered_batch(batch.accepted, accepted_bytes, turn.ns);
            }
            for _ in 0..batch.consumed {
                let b = self.rx.front_mut().expect("received prefix");
                let len = b.next_len();
                if b.advance() {
                    buffers.recycle(self.rx.pop_front().unwrap());
                }
                turn.packets -= 1;
                turn.bytes -= len;
            }
            if let Some(error) = batch.error {
                self.sink_error = Some(self.context.endpoint.delivery_error(error));
            }
            if let Some(idle) = self.context.bare_idle {
                if batch.accepted != 0 {
                    self.idle = Some(turn.now + idle.replied);
                }
            } else {
                self.idle = (!self.sink.pending() && self.rx.is_empty())
                    .then_some(turn.now + REPLY_IDLE_TIMEOUT);
            }
            if self.sink.pending() {
                return Ok(());
            }
            if let Some(error) = self.sink_error.take() {
                return Err(error);
            }
            if batch.consumed < count {
                // The sink registered for credit. Its wake owns the unconsumed prefix.
                return Ok(());
            }
        }
        if self.idle.is_some_and(|at| turn.now >= at) {
            return Err(io::Error::new(io::ErrorKind::TimedOut, ReplyIdleTimeout));
        }
        Ok(())
    }
}
