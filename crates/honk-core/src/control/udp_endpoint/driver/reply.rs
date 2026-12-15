use super::*;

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

#[allow(clippy::too_many_arguments)]
pub(super) async fn receive_loop(
    endpoint: Arc<UdpEndpoint>,
    bare_idle: Option<ReplyIdle>,
    reply_socket: Arc<ReplySocket>,
    foreign_replies: Arc<ForeignReplySockets>,
    client_addr: SocketAddr,
    client_dst: SocketAddr,
    alive_set: Arc<honk_outbound::alive::AliveDialerSet>,
    stats: Arc<StatsManager>,
    outbound_tracker: Arc<OutboundTracker>,
) -> io::Result<()> {
    let transport = endpoint.flow_transport().expect("private flow transport");
    let mut slot = honk_outbound::proxy::DatagramSlot::new(super::super::budget::RECEIVE_BYTES);
    let mut due = tokio::time::Instant::now() + ReplyIdle::window(bare_idle, false);
    let reply_idle_timeout = tokio::time::sleep_until(due);
    tokio::pin!(reply_idle_timeout);
    loop {
        if bare_idle.is_none() {
            due = tokio::time::Instant::now() + REPLY_IDLE_TIMEOUT;
        } else if tokio::time::Instant::now() >= due {
            return Err(io::Error::new(io::ErrorKind::TimedOut, ReplyIdleTimeout));
        }
        let received = tokio::select! {
            biased;
            packet = transport.recv_packets(std::slice::from_mut(&mut slot)) => Some(packet),
            _ = reply_idle_elapsed(reply_idle_timeout.as_mut(), due) => None,
        };
        let (payload, source) = match received {
            Some(Ok(1)) => match slot.take_packet()? {
                Some(packet) => packet,
                None => continue,
            },
            Some(Ok(_)) => return Err(io::Error::other("invalid single-slot receive count")),
            Some(Err(error)) => return Err(error),
            None => {
                return Err(io::Error::new(io::ErrorKind::TimedOut, ReplyIdleTimeout));
            }
        };
        let Some(source) = endpoint.accept_reply(source, client_addr, client_dst)? else {
            continue;
        };
        let _delivery = bare_idle
            .map(|_| endpoint.begin_delivery())
            .transpose()
            .map_err(local_reply_error)?;
        let foreign;
        let reply_socket = if source == client_dst {
            reply_socket.as_ref()
        } else {
            match foreign_replies.get(reply_socket.scope(), source, endpoint.packet_source()) {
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
        let n = payload.len();
        let delivery = reply_socket.send_to(payload, client_addr);
        let delivered = if bare_idle.is_some() {
            tokio::select! {
                biased;
                _ = reply_idle_elapsed(reply_idle_timeout.as_mut(), due) => {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, ReplyIdleTimeout));
                }
                result = delivery => result,
            }
        } else {
            delivery.await
        };
        delivered.map_err(|error| endpoint.delivery_error(error))?;
        endpoint.delivered_batch(
            1,
            n,
            &alive_set,
            &stats,
            &outbound_tracker,
            monotonic_nanos(),
        );
        if let Some(idle) = bare_idle {
            due = tokio::time::Instant::now() + idle.replied;
        }
    }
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
