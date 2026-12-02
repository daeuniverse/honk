use super::*;
use crate::control::udp_endpoint::direct::Native;

impl DirectUdpFlow {
    pub(in crate::control::udp_endpoint) fn queue_selected(
        &mut self,
        cell: Buffer,
        max_buffers: usize,
    ) {
        debug_assert!(self.rx.len() < max_buffers);
        self.rx.push_back(cell);
    }

    #[cfg(test)]
    pub(in crate::control::udp_endpoint) fn collect_published_reply(&mut self) -> io::Result<()> {
        self.collect(monotonic_nanos())
    }

    pub(in crate::control::udp_endpoint) fn settle_closing(&mut self, n: &mut Native, t: &Turn) {
        if let Some((offered, Ok(sent))) = n.collect(&self.socket, &mut self.tx) {
            self.confirm(sent, offered, t);
        }
    }

    pub(super) fn ring_before(&mut self, n: &mut Native, t: &Turn) -> io::Result<Option<bool>> {
        if n.entry(&self.socket).finished {
            self.settle_closing(n, t);
            return Ok(Some(false));
        }
        n.attach(&self.socket, self.rx.capacity())?;
        let stopped = self.socket.stopped() || self.context.endpoint.retired();
        if let Some((offered, result)) = n.collect(&self.socket, &mut self.tx) {
            match result {
                Ok(sent) => {
                    self.confirm(sent, offered, t);
                }
                Err(_) if stopped => (),
                Err(_) if n.entry(&self.socket).timed_out => {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                Err(e) => {
                    self.send_failed(e, t)?;
                }
            }
        }
        let e = n.entry(&self.socket);
        if e.offered != 0
            && (stopped
                || self
                    .send_started
                    .is_some_and(|at| t.now >= at + TRANSPORT_SEND_TIMEOUT))
        {
            e.timed_out = !stopped;
            n.retire(&self.socket);
            return Ok(Some(true));
        }
        if !stopped && e.timed_out {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(None)
    }
}
