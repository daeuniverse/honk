use super::*;
use crate::control::udp_endpoint::direct::Native;

const MAX_FLOW_RX_BUFFERS: usize = 4;

impl DirectUdpFlow {
    pub(in crate::control::udp_endpoint) fn try_queue_selected(
        &mut self,
        cell: Buffer,
    ) -> Result<(), Buffer> {
        if self.rx.len() >= MAX_FLOW_RX_BUFFERS {
            self.context.endpoint.native.dropped("rx_queue_full", None);
            return Err(cell);
        }
        self.rx.push_back(cell);
        Ok(())
    }

    #[cfg(test)]
    pub(in crate::control::udp_endpoint) fn selected_count(&self) -> usize {
        self.rx.len()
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
        let timed_out = n.entry(&self.socket).timed_out;
        if timed_out {
            if !stopped && !n.send_drained(&self.socket) {
                return Ok(Some(true));
            }
            n.entry(&self.socket).timed_out = false;
        }
        if let Some((offered, result)) = n.collect(&self.socket, &mut self.tx) {
            match result {
                Ok(sent) => {
                    self.confirm(sent, offered, t);
                }
                Err(_) if stopped => (),
                Err(e) if timed_out && e.raw_os_error() == Some(libc::ECANCELED) => {
                    self.send_failed(
                        io::Error::new(
                            io::ErrorKind::TimedOut,
                            "UDP PacketTransport send timed out",
                        ),
                        t,
                    )?;
                }
                Err(e) => {
                    self.send_failed(e, t)?;
                }
            }
        }
        if stopped && (timed_out || n.entry(&self.socket).offered != 0) {
            n.retire(&self.socket);
            if n.entry(&self.socket).offered == 0 {
                self.socket.wake();
            }
            return Ok(Some(true));
        }
        if n.entry(&self.socket).offered != 0
            && self
                .send_started
                .is_some_and(|at| t.now >= at + TRANSPORT_SEND_TIMEOUT)
        {
            n.entry(&self.socket).timed_out = true;
            n.cancel_send(&self.socket);
            return Ok(Some(true));
        }
        Ok(None)
    }
}
