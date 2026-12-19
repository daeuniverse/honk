use super::*;
use crate::control::netstack::BatchSend;
use honk_outbound::proxy::MAX_NATIVE_DATAGRAMS;

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct LocalReplyError(#[source] io::Error);

fn local_reply_error(error: io::Error) -> io::Error {
    io::Error::new(error.kind(), LocalReplyError(error))
}

pub(super) fn is_local_reply_error(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|source| source.is::<LocalReplyError>())
}

// A cancelled physical send can collect already published receipts in its destructor.
// Keep this guard outside the send future and settle only newly accepted datagrams.
struct PrivatePrefix<'a> {
    endpoint: &'a UdpEndpoint,
    alive: &'a honk_outbound::alive::AliveDialerSet,
    stats: &'a StatsManager,
    outbound: &'a OutboundTracker,
    sent: &'a Mutex<BatchSend>,
    count: usize,
    bytes: usize,
}

impl PrivatePrefix<'_> {
    fn flush(&mut self) -> bool {
        let (count, bytes) = {
            let sent = self.sent.lock();
            (sent.accepted, sent.bytes)
        };
        if count > self.count {
            let delta = (count - self.count, bytes - self.bytes);
            (self.count, self.bytes) = (count, bytes);
            self.endpoint.delivered_batch(
                delta.0,
                delta.1,
                self.alive,
                self.stats,
                self.outbound,
                monotonic_nanos(),
            );
            true
        } else {
            false
        }
    }
}

impl Drop for PrivatePrefix<'_> {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn receive_loop(
    endpoint: Arc<UdpEndpoint>,
    bare_idle: Option<ReplyIdle>,
    reply_socket: Arc<ReplySocket>,
    pool: Arc<UdpEndpointPool>,
    client_addr: SocketAddr,
    client_dst: SocketAddr,
    alive_set: Arc<honk_outbound::alive::AliveDialerSet>,
    stats: Arc<StatsManager>,
    outbound_tracker: Arc<OutboundTracker>,
) -> io::Result<()> {
    let transport = endpoint.flow_transport().expect("private flow transport");
    let mut slots = budget::ReceiveSlots::new();
    let mut burst = source::ReplyBurst::<()>::default();
    let mut due = tokio::time::Instant::now() + ReplyIdle::window(bare_idle, false);
    let reply_idle_timeout = tokio::time::sleep_until(due);
    tokio::pin!(reply_idle_timeout);
    let send = async |reply_socket: &ReplySocket,
                      run: &[&[u8]],
                      mut timer: std::pin::Pin<&mut tokio::time::Sleep>,
                      due: &mut tokio::time::Instant|
           -> io::Result<()> {
        let _delivery = bare_idle
            .map(|_| endpoint.begin_delivery())
            .transpose()
            .map_err(local_reply_error)?;
        let sent = Mutex::default();
        let current = || !endpoint.retired();
        let result = {
            let mut prefix = PrivatePrefix {
                endpoint: &endpoint,
                alive: &alive_set,
                stats: &stats,
                outbound: &outbound_tracker,
                sent: &sent,
                count: 0,
                bytes: 0,
            };
            let mut send =
                std::pin::pin!(reply_socket.send_batch(run, client_addr, &sent, &current));
            std::future::poll_fn(|cx| {
                if !current() {
                    return Poll::Ready(Ok(()));
                }
                let result = send.as_mut().poll(cx);
                if prefix.flush()
                    && let Some(idle) = bare_idle
                {
                    *due = tokio::time::Instant::now() + idle.replied;
                }
                if result.is_ready() {
                    return result;
                }
                if bare_idle.is_some() {
                    if timer.as_mut().deadline() != *due {
                        timer.as_mut().reset(*due);
                    }
                    if timer.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            ReplyIdleTimeout,
                        )));
                    }
                }
                Poll::Pending
            })
            .await
        };
        result.map_err(|error| endpoint.delivery_error(error))?;
        Ok(())
    };
    let flush = async |burst: &mut source::ReplyBurst<()>,
                       timer: std::pin::Pin<&mut tokio::time::Sleep>,
                       due: &mut tokio::time::Instant|
           -> io::Result<()> {
        let mut run = [&[][..]; honk_netstack::MAX_USO_TX];
        if let Some(((), _, len)) = burst.take(&mut run) {
            send(&reply_socket, &run[..len], timer, due).await?;
        }
        Ok(())
    };
    while !endpoint.retired() {
        let received = 'read: {
            let mut read = std::pin::pin!(transport.recv_packets(slots.buffers()));
            if burst.pending() {
                let next = std::future::poll_fn(|cx| Poll::Ready(read.as_mut().poll(cx))).await;
                if let Poll::Ready(result) = next {
                    break 'read result;
                }
                flush(&mut burst, reply_idle_timeout.as_mut(), &mut due).await?;
                if endpoint.retired() {
                    return Ok(());
                }
            }
            if bare_idle.is_none() {
                due = tokio::time::Instant::now() + REPLY_IDLE_TIMEOUT;
            } else if tokio::time::Instant::now() >= due {
                return Err(io::Error::new(io::ErrorKind::TimedOut, ReplyIdleTimeout));
            }
            tokio::select! {
                biased;
                packet = read.as_mut() => packet,
                _ = reply_idle_elapsed(reply_idle_timeout.as_mut(), due) => {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, ReplyIdleTimeout));
                }
            }
        };
        let n = match received {
            Ok(n) if (1..=slots.buffers().len()).contains(&n) => n,
            other => {
                flush(&mut burst, reply_idle_timeout.as_mut(), &mut due).await?;
                return Err(other
                    .err()
                    .unwrap_or_else(|| io::Error::other("invalid UDP receive count")));
            }
        };
        let burst_candidate = slots.full_tier() && n > 1;
        let (used, room) = burst.extend(client_addr, &slots.buffers()[..n]);
        if burst.pending() {
            // Only the fixed relay can join this run, never an unvalidated foreign peer.
            for _ in 0..used {
                endpoint.native.reply_received();
            }
            if room && burst_candidate && transport.continue_receive_burst() {
                continue;
            }
            flush(&mut burst, reply_idle_timeout.as_mut(), &mut due).await?;
        }
        let mut packets = slots.buffers()[used..n].iter_mut().peekable();
        while let Some(slot) = packets.next() {
            if endpoint.retired() {
                return Ok(());
            }
            let Some((payload, peer)) = slot.take_packet()? else {
                continue;
            };
            let Some(source) = endpoint.accept_reply(peer, client_addr, client_dst)? else {
                continue;
            };
            let foreign;
            let reply_socket = if source == client_dst {
                reply_socket.as_ref()
            } else {
                match pool.foreign_replies.get(
                    reply_socket.scope(),
                    source,
                    endpoint.packet_source(),
                ) {
                    Ok(socket) => {
                        foreign = socket;
                        foreign.as_ref()
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        debug!("UDP reply socket capacity exhausted for {}", source);
                        endpoint
                            .native
                            .dropped("reply_socket_capacity", Some("capacity"));
                        continue;
                    }
                    Err(error) if is_auxiliary_retirement(&error) => {
                        return Err(local_reply_error(error));
                    }
                    Err(error) => {
                        endpoint
                            .native
                            .dropped("reply_socket_failed", Some("reply_socket_failed"));
                        endpoint.native.finish(UdpTerminal::ReplySocketFailed);
                        return Err(local_reply_error(error));
                    }
                }
            };
            let mut run = [&[][..]; MAX_NATIVE_DATAGRAMS];
            run[0] = payload;
            let mut len = 1;
            let mut same_peer = true;
            // Leave errors and other sockets for the next head, after this prefix commits.
            let same_socket = |slot: &&mut honk_outbound::proxy::DatagramSlot| {
                matches!(&slot.packet, Ok(Some((range, peer)))
                    if (endpoint.target_is_domain || *peer == source) && slot.wire.get(range.clone()).is_some())
            };
            while let Some(next) = packets.next_if(same_socket) {
                let (data, next_peer) = next.take_packet()?.expect("checked reply");
                same_peer &= next_peer == peer;
                if endpoint
                    .accept_reply(next_peer, client_addr, client_dst)?
                    .is_none()
                {
                    break;
                }
                run[len] = data;
                len += 1;
            }
            if burst_candidate
                && n - used == len
                && len > 1
                && same_peer
                && source == client_dst
                && peer == endpoint.relay_addr
                && transport.continue_receive_burst()
                && burst.start(&pool, reply_socket, client_addr, peer, &run[..len], || ())
            {
                break;
            }
            send(
                reply_socket,
                &run[..len],
                reply_idle_timeout.as_mut(),
                &mut due,
            )
            .await?;
        }
        let bare = bare_idle.is_some();
        let now = tokio::time::Instant::now();
        let funded = if bare && slots.funded_slots() > 1 {
            slots.poll_shrink(
                Some(transport),
                n,
                || !endpoint.retired() && transport.receive_backlog(),
                now,
            )
        } else {
            slots.grow(
                Some(transport),
                n,
                || !endpoint.retired() && transport.receive_backlog(),
                pool.memory_budget.as_ref(),
                pool.live_cap.as_ref(),
                bare,
                now,
            )
        };
        endpoint.set_receive_slots(funded as u8);
    }
    Ok(())
}

impl UdpEndpoint {
    pub(in crate::control::udp_endpoint) fn accept_reply(
        &self,
        source: SocketAddr,
        client: SocketAddr,
        dst: SocketAddr,
    ) -> io::Result<Option<SocketAddr>> {
        if !self
            .flow_transport()
            .is_some_and(|t| source == self.relay_addr || t.allows_full_cone_replies())
            && !self.validate_reply_peer(source)
        {
            self.native.dropped("unexpected_reply_peer", None);
            return Ok(None);
        }
        self.native.reply_received();
        let source = if self.target_is_domain { dst } else { source };
        if source.is_ipv4() != client.is_ipv4() {
            self.native
                .dropped("reply_family_mismatch", Some("reply_family_mismatch"));
            self.native.finish(UdpTerminal::ReplyFamilyMismatch);
            return Err(local_reply_error(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "UDP reply source {source} and client {client} use different address families"
                ),
            )));
        }
        Ok(Some(source))
    }

    pub(in crate::control::udp_endpoint) fn delivery_error(&self, error: io::Error) -> io::Error {
        if !is_auxiliary_retirement(&error) {
            self.native
                .dropped("client_delivery_failed", Some("client_send_failed"));
            self.native.finish(UdpTerminal::ClientDeliveryFailed);
        }
        local_reply_error(error)
    }

    pub(in crate::control::udp_endpoint) fn delivered_batch(
        &self,
        count: usize,
        bytes: usize,
        alive: &honk_outbound::alive::AliveDialerSet,
        stats: &StatsManager,
        outbound: &OutboundTracker,
        now: i64,
    ) {
        self.mark_reply_at(now, count);
        if let Some(elapsed) = self.take_first_reply_metric() {
            stats.record_udp_first_reply_latency(elapsed);
        }
        self.tracker_download(bytes as u64);
        self.score_reply(bytes as u64);
        outbound.add_bytes(0, bytes as u64);
        if self.take_alive_report_slot_at(now) {
            if let Some(evidence) = &self.evidence {
                evidence.report_reply();
                if evidence.is_route() {
                    return;
                }
            }
            alive.apply_signal(honk_outbound::alive::HealthSignal::TrafficSuccess(
                self.node_id,
                honk_outbound::alive::ProbeDomain::DataUdp,
                self.health_family,
            ));
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
