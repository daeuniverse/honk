use super::super::direct::{Buffers, Drive, READ, ReactorFlow, Socket, Start, Turn, WRITE};
use super::local_view::LocalView;
use super::*;
use crate::control::netstack::direct_reply::DirectReplySink;
use honk_io::udp::{Buffer, MAX_SEND as TURN};
use std::collections::VecDeque;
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
    socket: Arc<Socket>,
    waker: Waker,
    ready: Option<oneshot::Sender<()>>,
    single_head: bool,
    rx_first: bool,
    gso: bool,
    rx: VecDeque<Buffer>,
    sink: DirectReplySink,
    sink_error: Option<io::Error>,
    delivery: Option<Delivery>,
    read_retry: Option<Instant>,
    write_retry: Option<Instant>,
    view: LocalView<()>,
    // The pool's join witness is last, after endpoint, sink, and driver retirement guards.
    _owner: Start,
}

impl DirectUdpFlow {
    pub(in crate::control::udp_endpoint) fn memory_bytes(rx_buffers: usize) -> usize {
        size_of::<Self>() + TURN * size_of::<QueuedDatagram>() + rx_buffers * size_of::<Buffer>()
    }

    pub(in crate::control::udp_endpoint) fn new(
        mut launch: DriverLaunch,
        socket: Arc<Socket>,
        owner: Start,
        index: usize,
        rx_buffers: usize,
    ) -> io::Result<Self> {
        let context = &mut launch.context;
        context.client_addr = source::normalize_socket_addr(context.client_addr);
        context.client_dst = source::normalize_socket_addr(context.client_dst);
        let ReplySocketFd::Packet(sender) = &context.reply_socket.socket else {
            return Err(io::Error::other("Direct queue requires a packet sink"));
        };
        let sink = DirectReplySink::new(sender, context.client_addr, index)?;
        let (view, ready_tx) = LocalView::new(launch, ());
        Ok(Self {
            view,
            waker: socket.watch.waker(),
            socket,
            ready: Some(ready_tx),
            single_head: false,
            rx_first: true,
            gso: true,
            rx: VecDeque::with_capacity(rx_buffers),
            sink,
            sink_error: None,
            delivery: None,
            read_retry: None,
            write_retry: None,
            _owner: owner,
        })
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
            return Err(self.view.context.endpoint.delivery_error(error));
        }
        Ok(())
    }

    fn delivered_batch(&self, count: usize, bytes: usize, now: i64) {
        let c = &self.view.context;
        c.endpoint.delivered_batch(
            count,
            bytes,
            &c.alive_set,
            &c.stats,
            &c.outbound_tracker,
            now,
        );
    }

    fn step(&mut self, drive: &mut Drive<'_>, turn: &mut Turn) -> io::Result<bool> {
        if let Some(ready) = self.ready.take() {
            let _ = ready.send(());
        }
        match self.view.start(&self.waker) {
            Poll::Pending => return Ok(true),
            Poll::Ready(Err(_)) => return Ok(false),
            Poll::Ready(Ok(())) => (),
        }
        // A partial TUN submission retains only the uncommitted suffix. Do
        // not offer it again if credit and the bare deadline wake together.
        if self.view.context.bare_idle.is_some() && self.view.idle.is_some_and(|at| turn.now >= at)
        {
            return Err(io::Error::new(io::ErrorKind::TimedOut, ReplyIdleTimeout));
        }
        if self.view.ack.is_none() {
            if !self.view.pending() {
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

    fn transmit(&mut self, drive: &mut Drive<'_>, turn: &mut Turn) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        if drive
            .native
            .as_deref_mut()
            .is_some_and(|r| r.entry(&self.socket).offered != 0 || !r.send_drained(&self.socket))
        {
            return Ok(());
        }
        while self.view.prepare(&self.waker, turn)? {
            let c = &self.view.context;
            let result = if self
                .view
                .started
                .is_some_and(|at| turn.now >= at + TRANSPORT_SEND_TIMEOUT)
            {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "UDP PacketTransport send timed out",
                ))
            } else {
                if self.write_retry.is_some_and(|at| turn.now < at)
                    || !self.socket.watch.interested(WRITE)
                {
                    return Ok(());
                }
                self.write_retry = None;
                if c.endpoint.dead.load(Ordering::Acquire) {
                    return Err(io::ErrorKind::ConnectionAborted.into());
                }
                self.send_batch(drive, turn)
            };
            drive.sent_established |= self.view.ack.is_none() && result.is_ok();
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
        Ok(())
    }

    fn confirm(&mut self, sent: usize, offered: usize, turn: &Turn) -> usize {
        self.single_head = sent < offered;
        let mut bytes = 0;
        for _ in 0..sent {
            let packet = self.view.tx.pop_front().expect("submitted prefix");
            let length = packet.data.len();
            bytes += length;
            let c = &self.view.context;
            accepted_send(&c.endpoint);
            settle_send(
                &c.endpoint,
                &c.stats,
                &c.outbound_tracker,
                length,
                self.view.first,
                self.view.started.filter(|_| self.view.first),
                Ok(None),
                turn.ns,
                c.bare_idle.is_none(),
            )
            .expect("successful socket submission");
            self.view.transmitted(1, turn.now, &self.waker);
        }
        bytes
    }

    fn report_physical_send(&self, error: &io::Error) {
        if let Some(fact) = honk_outbound::socket_error::PhysicalSocketError::from_syscall(
            self.socket.target().ip(),
            error,
        ) {
            self.view.context.stats.report_physical_failure(fact);
        }
    }

    fn send_failed(&mut self, error: io::Error, turn: &Turn) -> io::Result<bool> {
        let error = match self.socket.watch.retry(error, WRITE, turn.now) {
            Ok(at) => {
                self.write_retry = at;
                return Ok(false);
            }
            Err(e) => e,
        };
        let c = &self.view.context;
        let failure = settle_send(
            &c.endpoint,
            &c.stats,
            &c.outbound_tracker,
            self.view.tx[0].data.len(),
            self.view.first,
            self.view.started.filter(|_| self.view.first),
            Err(classify_send_error(&c.endpoint, error)),
            turn.ns,
            c.bare_idle.is_none(),
        )
        .unwrap_err();
        if self.view.first || !matches!(failure, PacketSendFailure::Congestion(_)) {
            return Err(failure.into_io_error());
        }
        self.view.tx.pop_front();
        self.single_head = false;
        self.view.transmitted(1, turn.now, &self.waker);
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
            self.view.idle = Some(turn.now + REPLY_IDLE_TIMEOUT);
        }
        loop {
            if self.view.context.bare_idle.is_some() && self.delivery.is_none() {
                self.delivery = Some(self.view.context.endpoint.begin_delivery()?);
            }
            self.read_batch(drive, turn)?;
            if self.rx.is_empty() {
                self.delivery = None;
                break;
            }
            if turn.packets == 0 || turn.bytes == 0 {
                self.socket.watch.wake();
                return Ok(());
            }
            let buffers = &mut *drive.buffers;
            while self.rx.front().is_some_and(|b| b.invalid.is_some()) {
                let size = self.rx[0].next_len().min(budget::RECEIVE_BYTES);
                if turn.packets == 0 || size > turn.bytes {
                    self.socket.watch.wake();
                    return Ok(());
                }
                turn.packets -= 1;
                turn.bytes -= size;
                if self.rx[0].advance() {
                    buffers.recycle(self.rx.pop_front().unwrap());
                }
            }
            if self.rx.is_empty() {
                if self.view.context.bare_idle.is_none() {
                    self.view.idle = Some(turn.now + REPLY_IDLE_TIMEOUT);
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
                self.socket.watch.wake();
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
                self.sink_error = Some(self.view.context.endpoint.delivery_error(error));
            }
            if let Some(idle) = self.view.context.bare_idle {
                if batch.accepted != 0 {
                    self.view.idle = Some(turn.now + idle.replied);
                }
            } else {
                self.view.idle = (!self.sink.pending() && self.rx.is_empty())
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
        if self.view.idle.is_some_and(|at| turn.now >= at) {
            return Err(io::Error::new(io::ErrorKind::TimedOut, ReplyIdleTimeout));
        }
        Ok(())
    }
}

impl ReactorFlow for DirectUdpFlow {
    #[cfg(target_os = "linux")]
    fn direct_mut(&mut self) -> &mut Self {
        self
    }
    fn deadline(&self) -> Option<Instant> {
        [
            self.view.idle,
            self.view.started.map(|at| at + TRANSPORT_SEND_TIMEOUT),
            self.write_retry,
            self.read_retry,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    fn recycle(&mut self, buffers: &mut Buffers) {
        buffers.waiting.retain(|w| !w.will_wake(&self.waker));
        for cell in self.rx.drain(..) {
            buffers.recycle(cell);
        }
    }

    fn cancel(&mut self) {
        let _ = self.collect(monotonic_nanos());
        let endpoint = &self.view.context.endpoint;
        endpoint.kill(true);
        endpoint.native.finish(UdpTerminal::IntentionalRetirement);
        if let Some(ack) = self.view.ack.take() {
            let _ = ack.send(Err(retired_send(
                endpoint.packet_source(),
                "capture owner closed",
            )));
        }
        self.view.io.completed = !self.socket.watch.aborted();
    }

    fn service(&mut self, drive: &mut Drive<'_>, turn: &mut Turn) -> bool {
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
                if self.socket.watch.stopped() || self.view.context.endpoint.retired() {
                    self.cancel();
                    return false;
                }
                self.step(drive, turn)
            }
        };
        if matches!(result, Ok(false)) {
            self.view.io.completed = true;
            return false;
        }
        if let Err(error) = result {
            self.view.finish(error, false);
            return false;
        }
        true
    }
}
