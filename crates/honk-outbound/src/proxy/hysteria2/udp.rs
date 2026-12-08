use super::*;
use crate::proxy::DatagramSlot;

/// Framed UDP transport over the shared Hysteria2 QUIC connection: UDP
/// message datagrams go straight onto the connection and inbound datagrams
/// arrive through the session demux queue.
pub struct Hy2UdpTransport {
    pub(super) state: Arc<crate::quic::TrackedState<Hy2ConnState>>,
    pub(super) session_id: u32,
    pub(super) packet_id: AtomicU16,
    pub(super) rx: ReceiveMutex<(mpsc::Receiver<UdpInbound>, Defragmenter)>,
    pub(super) backlog: AtomicBool,
    pub(super) addr: String,
    pub(super) target_domain_len: Option<usize>,
    pub(super) target: SocketAddr,
    pub(super) request_observer: Option<crate::runtime::flow_observation::FlowObserver>,
}

impl std::fmt::Debug for Hy2UdpTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hy2UdpTransport")
            .field("session_id", &self.session_id)
            .field("target", &self.target)
            .finish()
    }
}

impl Drop for Hy2UdpTransport {
    fn drop(&mut self) {
        self.state.sessions.lock().remove(&self.session_id);
        self.state.open.fetch_sub(1, Ordering::Relaxed);
    }
}

#[async_trait::async_trait]
impl crate::proxy::MultiTargetTransport for Hy2UdpTransport {
    async fn send_to(
        &self,
        target: std::net::SocketAddr,
        domain: Option<&str>,
        data: &[u8],
        _confirmed: bool,
        admitted: Option<&std::sync::atomic::AtomicBool>,
    ) -> std::io::Result<()> {
        self.send_to(target, domain, data, admitted).await
    }
    fn carrier_addr(&self) -> Option<std::net::SocketAddr> {
        Some(self.server_addr())
    }
    fn is_interruption(&self, _: &std::io::Error) -> bool {
        false
    }
}

#[async_trait]
impl PacketTransport for Hy2UdpTransport {
    fn relay_addr(&self) -> SocketAddr {
        self.target
    }
    fn allows_full_cone_replies(&self) -> bool {
        true
    }
    fn send_timeout(&self) -> Duration {
        self.state.path_health.send_timeout()
    }
    fn record_quic_send_started(&self) -> QuicSendToken {
        self.state.path_health.record_send_started(&self.state.conn)
    }
    fn record_quic_send_success(&self, token: QuicSendToken) {
        self.state
            .path_health
            .record_send_success(token, &self.state.conn);
    }
    fn record_quic_send_timeout(&self, token: QuicSendToken) {
        if self
            .state
            .path_health
            .record_send_timeout(token, &self.state.conn)
        {
            crate::quic::record_quic_send_timeout();
        }
    }
    fn record_quic_send_failure(&self, token: QuicSendToken) {
        self.state.path_health.record_send_failure(token);
    }

    fn quic_stall_episode(&self) -> Option<u64> {
        self.state.path_health.stall_episode()
    }
    fn send_timeout_is_congestion(&self) -> bool {
        true
    }

    async fn send_packet(&self, data: &[u8]) -> io::Result<()> {
        self.send_to(self.target, self.target_domain(), data, None)
            .await
    }

    async fn recv_packet(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.receive(buf, &mut []).await.map(|(packet, _)| packet)
    }

    async fn recv_packets(&self, slots: &mut [DatagramSlot]) -> io::Result<usize> {
        let (first, rest) = slots.split_first_mut().ok_or(io::ErrorKind::InvalidInput)?;
        let ((len, peer), count) = self.receive(&mut first.wire, rest).await?;
        first.packet = Ok(Some((0..len, peer)));
        Ok(count)
    }

    fn receive_backlog(&self) -> bool {
        self.backlog.load(Ordering::Acquire)
    }
}

impl Hy2UdpTransport {
    async fn receive(
        &self,
        first: &mut [u8],
        rest: &mut [DatagramSlot],
    ) -> io::Result<((usize, SocketAddr), usize)> {
        crate::quic::defrag::receive(
            &self.rx,
            &self.backlog,
            first,
            rest,
            |msg, defrag, buf| {
                let peer = match msg.addr {
                    crate::proxy::addr::SocksAddr::V4(peer) => peer.into(),
                    crate::proxy::addr::SocksAddr::V6(peer) => peer.into(),
                    crate::proxy::addr::SocksAddr::Domain(domain, port) => {
                        crate::proxy::addr::dialed_domain_peer(
                            self.target_domain(),
                            self.target,
                            domain,
                            port,
                        )?
                    }
                };
                defrag
                    .feed(
                        msg.packet_id,
                        msg.frag_id,
                        msg.frag_total,
                        Some(peer),
                        msg.data,
                        buf,
                    )
                    .map(|packet| {
                        packet.map_err(|_| {
                            io::Error::new(
                                io::ErrorKind::InvalidData,
                                "hysteria2 packet exceeds buffer",
                            )
                        })
                    })
            },
            || {
                self.state.path_health.carrier_fault.classify_demux_closed(
                    self.state.conn.close_reason(),
                    "hysteria2 connection closed",
                )
            },
        )
        .await
    }

    pub fn server_addr(&self) -> SocketAddr {
        self.state.conn.remote_address()
    }

    fn target_domain(&self) -> Option<&str> {
        self.target_domain_len.map(|len| &self.addr[..len])
    }

    pub async fn send_to(
        &self,
        target: SocketAddr,
        target_domain: Option<&str>,
        data: &[u8],
        admitted: Option<&AtomicBool>,
    ) -> io::Result<()> {
        if data.len() > MAX_UDP_SIZE {
            return Err(crate::proxy::PacketRejection::InvalidSize.into());
        }
        let max_datagram = self.state.conn.max_datagram_size().ok_or_else(|| {
            let cause = self.state.conn.close_reason().map_or(
                crate::quic::SendDatagramError::UnsupportedByPeer,
                crate::quic::SendDatagramError::from,
            );
            self.state
                .path_health
                .carrier_fault
                .classify_io_error(io::Error::other(cause))
        })?;
        // Scoped so the 2 KiB address buffer is not kept in the future across
        // the send awaits: the enclosing driver future is shared by every
        // ordinary UDP transport and is moved on every packet.
        let packets = {
            let mut address;
            let addr = if target == self.target && target_domain == self.target_domain() {
                self.addr.as_str()
            } else {
                address = [0u8; MAX_ADDRESS_LENGTH as usize];
                let mut cursor = io::Cursor::new(address.as_mut_slice());
                if let Some(domain) = target_domain {
                    write!(cursor, "{domain}:{}", target.port())?;
                } else {
                    write!(cursor, "{target}")?;
                }
                let len = cursor.position() as usize;
                std::str::from_utf8(&address[..len]).expect("formatted address is UTF-8")
            };
            self.state.touch();
            let packet_id = self
                .packet_id
                .fetch_add(1, Ordering::Relaxed)
                .wrapping_add(1);
            fragment_udp_message(self.session_id, packet_id, addr, data, max_datagram)
                .map_err(io::Error::other)?
        };
        packets
            .send(&self.state.conn, admitted)
            .await
            .map_err(io::Error::other)
            .map_err(|e| self.state.path_health.carrier_fault.classify_io_error(e))?;
        if let Some(observer) = &self.request_observer {
            observer.milestone_once(crate::runtime::flow_observation::Milestone::TargetRequestSent);
        }
        Ok(())
    }
}
