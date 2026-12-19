use super::*;

impl DirectUdpFlow {
    /// The head is already admitted. A later expired packet ends the syscall prefix and is
    /// classified when it reaches the head, never before the preceding packets are submitted.
    pub(super) fn send_batch(
        &mut self,
        drive: &mut Drive<'_>,
        turn: &Turn,
    ) -> io::Result<Submission> {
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
        let mut bytes = 0;
        let parts = self.tx.iter().take(limit).enumerate().map_while(|(i, p)| {
            bytes += p.data.len();
            (bytes <= turn.bytes
                && (i == 0 || !p.expired_at((turn.ns / 1_000_000) as u32, QUEUED_PACKET_MAX_AGE)))
            .then_some(&p.data[..])
        });
        #[cfg(target_os = "linux")]
        if let Some(n) = drive.native.as_deref_mut() {
            let count = parts.count();
            let (sent, bytes) = n.submit(&self.socket, &mut self.tx, count)?;
            return Ok(Submission::Pending(sent, bytes));
        }
        let mut slices = [&[][..]; TURN];
        let mut count = 0;
        for (slot, data) in slices.iter_mut().zip(parts) {
            *slot = data;
            count += 1;
        }
        debug_assert!(count > 0);
        let result = self.socket.send_batch(&slices[..count], &mut self.gso);
        #[cfg(feature = "native-api")]
        if let Err(e) = &result {
            self.report_physical_send(e);
        }
        // This is after GSO fallback and never runs for a ring completion.
        #[cfg(all(feature = "embedded", packet_datapath))]
        if let Err(error) = &result
            && !self.socket.stopped()
        {
            self.context.endpoint.refuse_unsubmitted(&self.tx[0], error);
        }
        let (sent, segmented) = result?;
        drive.counts.submitted(sent, segmented);
        Ok(Submission::Complete(sent, count))
    }

    fn check_peer(c: &UdpDriverContext, buffer: &mut Buffer) -> io::Result<()> {
        if let Some(reason) = buffer.invalid {
            c.endpoint.native.dropped(reason, None);
        } else if c
            .endpoint
            .accept_reply(buffer.peer(), c.client_addr, c.client_dst)?
            .is_none()
        {
            buffer.invalid = Some("unexpected_reply_peer");
        }
        Ok(())
    }

    /// Prefetch at most one funded vector. Logical delivery, including empty datagrams, is
    /// separately bounded by the turn; a large prefetched suffix remains in its original slab.
    pub(super) fn read_batch(&mut self, drive: &mut Drive<'_>, turn: &mut Turn) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        if let Some(n) = drive.native.as_deref_mut() {
            let entry = n.entry(&self.socket);
            if let Some(err) = entry.rx_error.take() {
                return Err(err);
            }
            let count = std::mem::take(&mut entry.received);
            let start = self.rx.len() - count;
            for cell in self.rx.iter_mut().skip(start) {
                Self::check_peer(&self.context, cell)?;
            }
            if count != 0 && self.context.bare_idle.is_none() {
                self.idle = Some(turn.now + REPLY_IDLE_TIMEOUT);
            }
            return Ok(());
        }
        let buffers = &mut *drive.buffers;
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
        let n = match self.socket.receive_batch(&mut buffers.free[at..]) {
            Ok(n) => n,
            Err(e) => {
                turn.packets -= 1;
                self.read_retry = self.socket.retry(e, READ, turn.now)?;
                return Ok(());
            }
        };
        for buffer in &mut buffers.free[at..at + n] {
            Self::check_peer(&self.context, buffer)?;
        }
        for buffer in buffers.free.drain(at..at + n) {
            self.rx.push_back(buffer);
        }
        if n != 0 && self.context.bare_idle.is_none() {
            self.idle = Some(turn.now + REPLY_IDLE_TIMEOUT);
        }
        Ok(())
    }
}
