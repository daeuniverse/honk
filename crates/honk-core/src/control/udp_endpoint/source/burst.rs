use super::*;
use crate::control::udp_endpoint::driver::{
    Prefix, QUEUED_PACKET_MAX_AGE, ViewTx, send_before_deadline,
};
use honk_outbound::proxy::{BatchSendError, MAX_NATIVE_DATAGRAMS as CAP, QuicSendAttempt};
use std::collections::VecDeque;
use std::task::{Context, Poll};

const TURN_BYTES: usize = 256 << 10;
enum Submitted {
    Expired,
    Fragmented,
    Sent(usize, Option<Instant>),
}
pub(in crate::control::udp_endpoint) struct SourceBurst<'a> {
    view: &'a SourceEndpoint,
    io: &'a dyn AtomicDatagrams,
    quic: bool,
    refresh_on_send: bool,
    packets: VecDeque<QueuedDatagram>,
    _credit: Option<MemoryCharge>,
}
impl<'a> SourceBurst<'a> {
    pub(in crate::control::udp_endpoint) fn new(
        endpoint: &'a UdpEndpoint,
        io: &'a dyn AtomicDatagrams,
    ) -> Option<Self> {
        let EndpointTransport::Source(view) = &endpoint.transport else {
            return None;
        };
        let pool = view.owner.pool.upgrade()?;
        let credit = match &pool.memory_budget {
            Some(b) => Some(reserve_with_cap(
                b,
                pool.live_cap.as_ref(),
                CAP * size_of::<QueuedDatagram>(),
            )?),
            None => None,
        };
        Some(Self {
            view,
            io,
            quic: view.packet_transport().quic_path().is_some(),
            refresh_on_send: pool.bare_idle.is_none(),
            packets: VecDeque::with_capacity(CAP),
            _credit: credit,
        })
    }
    fn submit(
        &self,
        endpoint: &UdpEndpoint,
        cx: &mut Context<'_>,
        limit: usize,
        attempt: &mut Option<QuicSendAttempt<'a>>,
    ) -> Poll<io::Result<Submitted>> {
        // Fence view retirement through submission, not reply admission on the shared source.
        let _view = endpoint.send_gate.lock();
        if endpoint.dead.load(Ordering::Acquire) || !self.view.reply_admitted(self.view.owner.id) {
            return Poll::Ready(Err(retired_send(
                self.view.packet_source(),
                "UDP source or view retired before batch send",
            )));
        }
        let now = queue_now();
        let mut data = [&[][..]; CAP];
        let mut bytes = 0;
        let mut len = 0;
        for item in self.packets.iter().take(limit) {
            if item.expired_at(now, QUEUED_PACKET_MAX_AGE) {
                break;
            }
            if bytes + item.data.len() > TURN_BYTES {
                if len == 0 {
                    return Poll::Ready(Err(
                        honk_outbound::proxy::PacketRejection::InvalidSize.into()
                    ));
                }
                break;
            }
            bytes += item.data.len();
            data[len] = &item.data;
            len += 1;
        }
        if len == 0 {
            return Poll::Ready(Ok(Submitted::Expired));
        }
        let started = endpoint.record_send_start().then(Instant::now);
        if self.quic {
            attempt.get_or_insert_with(|| QuicSendAttempt::new(self.view.packet_transport()));
        }
        let n = match std::task::ready!(self.io.poll_send_batch(
            cx,
            self.view.target,
            self.view.target_domain.as_deref(),
            &data[..len]
        )) {
            Ok(n) => n,
            Err(BatchSendError::Fragmented) => return Poll::Ready(Ok(Submitted::Fragmented)),
            Err(BatchSendError::Io(e)) => return Poll::Ready(Err(e)),
        };
        assert!(
            (1..=len).contains(&n),
            "native send returned an invalid prefix"
        );
        self.view.note_sent();
        Poll::Ready(Ok(Submitted::Sent(n, started)))
    }
    async fn attempt(
        &self,
        endpoint: &UdpEndpoint,
        admitted: &AtomicBool,
        attempt: &mut Option<QuicSendAttempt<'a>>,
    ) -> io::Result<Submitted> {
        let mut gate = self.view.lock_sender().await;
        let first =
            std::future::poll_fn(|cx| Poll::Ready(self.submit(endpoint, cx, CAP, attempt))).await;
        let submitted = match first {
            Poll::Ready(result) => result?,
            Poll::Pending => {
                if !self.quic {
                    // Native sockets share a write waker; re-enter in FIFO order for a single head.
                    drop(gate);
                    gate = self.view.lock_sender().await;
                }
                std::future::poll_fn(|cx| self.submit(endpoint, cx, 1, attempt)).await?
            }
        };
        if let Submitted::Fragmented = submitted {
            let data = &self.packets[0].data;
            let start = self
                .view
                .send(endpoint, gate, data, false, Some(admitted), attempt)
                .await?;
            return Ok(Submitted::Sent(1, start));
        }
        Ok(submitted)
    }
    pub(in crate::control::udp_endpoint) async fn send(
        &mut self,
        tx: &mut ViewTx<'_>,
        first: QueuedDatagram,
        queue: &mut mpsc::Receiver<QueuedDatagram>,
    ) -> io::Result<()> {
        let endpoint = tx.endpoint;
        let deadline = tx.deadline();
        let mut bytes = first.data.len();
        self.packets.push_back(first);
        // Leave enough room for the next maximum-size wire datagram without taking a lookahead permit.
        while self.packets.len() < CAP && bytes <= TURN_BYTES - budget::RECEIVE_BYTES {
            let Ok(next) = queue.try_recv() else { break };
            bytes += next.data.len();
            self.packets.push_back(next);
        }
        let mut first_attempt = true;
        while !self.packets.is_empty() {
            if !first_attempt && tokio::time::Instant::now() >= deadline {
                if endpoint.retired() || !self.view.reply_admitted(self.view.owner.id) {
                    return Err(retired_send(
                        self.view.packet_source(),
                        "UDP endpoint retired while sending",
                    ));
                }
                self.packets.pop_front();
                endpoint.native.dropped("send_failed", Some("congestion"));
                continue;
            };
            first_attempt = false;
            let mut attempt = None;
            let admitted = AtomicBool::new(false);
            let sent = send_before_deadline(
                self.attempt(endpoint, &admitted, &mut attempt),
                tx.timer.as_mut(),
                deadline,
            )
            .await;
            let sent = match sent {
                Ok(Ok(Submitted::Expired)) => {
                    endpoint
                        .native
                        .dropped("queue_expired", Some("queue_expired"));
                    self.packets.pop_front();
                    continue;
                }
                Ok(Ok(Submitted::Fragmented)) => unreachable!("fragmented head handled in attempt"),
                Ok(Ok(Submitted::Sent(n, start))) => Ok(Ok((n, start))),
                Ok(Err(e)) => Ok(Err(e)),
                Err(e) => Err(e),
            };
            if let Err(failure) = tx.settle(
                Prefix::Burst(&mut self.packets, self.refresh_on_send),
                None,
                attempt,
                Some(&admitted),
                sent,
            ) {
                failure.follower(!self.quic)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::udp_endpoint::source_shared_tests::with_queued_source_packet;

    struct ReplyProbe<'a>(&'a SourceOwner);
    impl AtomicDatagrams for ReplyProbe<'_> {
        fn poll_send_batch(
            &self,
            _: &mut Context<'_>,
            _: SocketAddr,
            _: Option<&str>,
            payloads: &[&[u8]],
        ) -> Poll<Result<usize, BatchSendError>> {
            assert!(
                self.0.state.try_lock().is_some(),
                "batch send blocked reply admission"
            );
            assert_eq!(payloads, [b"queued".as_slice()]);
            Poll::Ready(Ok(1))
        }
    }

    #[tokio::test]
    async fn native_send_leaves_reply_admission_unlocked() {
        with_queued_source_packet(|endpoint, packet| {
            let EndpointTransport::Source(view) = &endpoint.transport else {
                panic!()
            };
            let io = ReplyProbe(&view.owner);
            let mut batch = SourceBurst::new(endpoint, &io).unwrap();
            batch.packets.push_back(packet);
            let mut cx = Context::from_waker(std::task::Waker::noop());
            assert!(matches!(
                batch.submit(endpoint, &mut cx, CAP, &mut None),
                Poll::Ready(Ok(Submitted::Sent(1, _)))
            ));
        })
        .await;
    }
}
