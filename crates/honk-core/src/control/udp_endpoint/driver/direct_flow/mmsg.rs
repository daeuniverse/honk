use super::*;

impl DirectUdpFlow {
    pub(super) fn send_batch(
        &mut self,
        drive: &mut Drive<'_>,
        turn: &Turn,
    ) -> io::Result<Submission> {
        let limit = if self.single_head { 1 } else { turn.packets };
        self.view.fill(limit);
        let parts = self.view.parts(limit, turn);
        #[cfg(target_os = "linux")]
        if let Some(n) = drive.native.as_deref_mut() {
            let count = parts.count();
            let (sent, bytes) = n.submit(&self.socket, &mut self.view.tx, count)?;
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
        if let Err(e) = &result {
            self.report_physical_send(e);
        }
        // This is after GSO fallback and never runs for a ring completion.
        #[cfg(all(feature = "embedded", packet_datapath))]
        if let Err(error) = &result
            && !self.socket.watch.stopped()
        {
            let view = &self.view;
            view.context.endpoint.refuse_unsubmitted(&view.tx[0], error);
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
                Self::check_peer(&self.view.context, cell)?;
            }
            if count != 0 && self.view.context.bare_idle.is_none() {
                self.view.idle = Some(turn.now + REPLY_IDLE_TIMEOUT);
            }
            return Ok(());
        }
        let buffers = &mut *drive.buffers;
        if !self.rx.is_empty()
            || !self.socket.watch.interested(READ)
            || self.read_retry.is_some_and(|at| turn.now < at)
        {
            return Ok(());
        }
        self.read_retry = None;
        if turn.packets == 0 || turn.bytes == 0 {
            self.socket.watch.wake();
            return Ok(());
        }
        self.socket
            .watch
            .prefetch(buffers, turn, &mut self.read_retry, &mut self.rx, |free| {
                self.socket.receive_batch(free)
            })?;
        for buffer in &mut self.rx {
            Self::check_peer(&self.view.context, buffer)?;
        }
        if !self.rx.is_empty() && self.view.context.bare_idle.is_none() {
            self.view.idle = Some(turn.now + REPLY_IDLE_TIMEOUT);
        }
        Ok(())
    }
}
