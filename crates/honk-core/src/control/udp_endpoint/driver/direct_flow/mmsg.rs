use super::*;
use crate::control::udp_endpoint::direct::batch;

impl DirectUdpFlow {
    /// The head is already admitted. A later expired packet ends the syscall prefix and is
    /// classified when it reaches the head, never before the preceding packets are submitted.
    pub(super) fn send_batch(&mut self, turn: &Turn) -> io::Result<(usize, usize)> {
        let limit = if self.single_head { 1 } else { turn.packets };
        while self.tx.len() < limit {
            if let Some(packet) = self
                .followers
                .next()
                .or_else(|| self.context.queue_rx.try_recv().ok())
            {
                self.tx.push_back(packet);
            } else {
                break;
            }
        }
        let mut slices = [&[][..]; TURN];
        let (mut count, mut bytes) = (0, 0);
        for packet in self.tx.iter().take(limit) {
            if bytes + packet.data.len() > turn.bytes
                || (count != 0
                    && packet.expired_at((turn.ns / 1_000_000) as u32, QUEUED_PACKET_MAX_AGE))
            {
                break;
            }
            slices[count] = &packet.data;
            count += 1;
            bytes += packet.data.len();
        }
        debug_assert!(count > 0);
        let sent = batch::offload::send(
            self.socket.fd(),
            self.socket.destination(),
            &slices[..count],
            &mut self.gso,
        )?;
        Ok((sent, count))
    }

    /// Prefetch at most one funded vector. Logical delivery, including empty datagrams, is
    /// separately bounded by the turn; a large prefetched suffix remains in its original slab.
    pub(super) fn read_batch(&mut self, buffers: &mut Buffers, turn: &mut Turn) -> io::Result<()> {
        if !self.rx.is_empty()
            || !self.socket.interested(READ)
            || self.read_retry.is_some_and(|at| turn.now < at)
        {
            return Ok(());
        }
        self.read_retry = None;
        if turn.packets == 0 || turn.bytes == 0 {
            self.socket.wake();
            return Ok(());
        }
        let count = buffers.free.len().min(turn.packets);
        if count == 0 {
            if !buffers.waiting.iter().any(|w| w.will_wake(&self.waker)) {
                buffers.waiting.push(self.waker.clone());
            }
            return Ok(());
        }
        let at = buffers.free.len() - count;
        let n = match batch::receive(self.socket.fd(), &mut buffers.free[at..]) {
            Ok(n) => n,
            Err(e) => {
                turn.packets -= 1;
                self.read_retry = self.socket.retry(e, READ, turn.now)?;
                return Ok(());
            }
        };
        for buffer in &mut buffers.free[at..at + n] {
            if let Some(reason) = buffer.invalid {
                self.context.endpoint.native.dropped(reason, None);
            } else if self
                .context
                .endpoint
                .accept_reply(
                    buffer.peer,
                    self.context.client_addr,
                    self.context.client_dst,
                )?
                .is_none()
            {
                buffer.invalid = Some("unexpected_reply_peer");
            }
        }
        for buffer in buffers.free.drain(at..at + n) {
            self.rx.push_back(buffer);
        }
        if n != 0 {
            self.idle = Some(turn.now + REPLY_IDLE_TIMEOUT);
        }
        Ok(())
    }
}
