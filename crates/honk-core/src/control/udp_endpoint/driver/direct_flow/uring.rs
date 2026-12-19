use super::*;
use crate::control::udp_endpoint::direct::{DirectUdpCounters, Native};

impl DirectUdpFlow {
    pub(in crate::control::udp_endpoint) fn flow_rx_cap(buffers: usize) -> usize {
        (buffers / 2).clamp(4, TURN)
    }

    pub(in crate::control::udp_endpoint) fn resident_rx_reserve(buffers: usize) -> usize {
        (buffers / 4).max(4)
    }

    pub(in crate::control::udp_endpoint) fn try_queue_selected(
        &mut self,
        cell: Buffer,
        limit: usize,
    ) -> Result<(), Buffer> {
        if self.rx.len() >= limit {
            self.context.endpoint.native.dropped("rx_queue_full", None);
            return Err(cell);
        }
        self.rx.push_back(cell);
        Ok(())
    }

    pub(in crate::control::udp_endpoint) fn trim_resident_rx(
        &mut self,
        excess: usize,
        buffers: &mut Buffers,
    ) -> usize {
        let count = excess.min(self.rx.len());
        for _ in 0..count {
            self.context.endpoint.native.dropped("rx_queue_full", None);
            buffers.recycle(self.rx.pop_back().unwrap());
        }
        count
    }

    pub(in crate::control::udp_endpoint) fn selected_count(&self) -> usize {
        self.rx.len()
    }

    #[cfg(test)]
    pub(in crate::control::udp_endpoint) fn collect_published_reply(&mut self) -> io::Result<()> {
        self.collect(monotonic_nanos())
    }

    fn record_late_send(&mut self, sent: usize) {
        let mut bytes = 0;
        for packet in self.tx.drain(..sent) {
            accepted_send(&self.context.endpoint);
            bytes += packet.data.len() as u64;
        }
        self.context.endpoint.tracker_upload(bytes);
        self.context.outbound_tracker.add_bytes(bytes, 0);
    }

    pub(in crate::control::udp_endpoint) fn settle_closing(
        &mut self,
        n: &mut Native,
        t: &Turn,
        counts: &mut DirectUdpCounters,
    ) {
        if let Some((offered, result)) = n.collect(&self.socket, &mut self.tx) {
            let Ok(sent) = result else {
                #[cfg(feature = "native-api")]
                self.report_physical_send(&result.unwrap_err());
                return;
            };
            counts.submitted(sent, sent > 1);
            if n.entry(&self.socket).finished {
                self.record_late_send(sent);
            } else {
                self.confirm(sent, offered, t);
            }
        }
    }

    pub(super) fn ring_before(
        &mut self,
        n: &mut Native,
        t: &Turn,
        counts: &mut DirectUdpCounters,
    ) -> io::Result<Option<bool>> {
        if n.entry(&self.socket).finished {
            self.settle_closing(n, t, counts);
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
            #[cfg(feature = "native-api")]
            if let Err(e) = &result {
                self.report_physical_send(e);
            }
            match result {
                Ok(sent) => {
                    // A rejected GSO prefix can complete as one plain datagram.
                    counts.submitted(sent, sent > 1);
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
