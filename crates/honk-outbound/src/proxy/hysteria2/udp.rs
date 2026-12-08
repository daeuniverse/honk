use super::*;
use crate::proxy::{
    AtomicDatagrams, BatchSendError, PacketSend, PacketSlots, RecvUdpFuture, SendUdpFuture,
};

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
    pub(super) reply_ports: crate::proxy::addr::ReplyPorts,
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
        self.state.conn.forget_datagram_writer(self.session_id);
        self.state.sessions.lock().remove(&self.session_id);
        self.state.open.fetch_sub(1, Ordering::Relaxed);
    }
}

impl crate::proxy::MultiTargetTransport for Hy2UdpTransport {
    fn enable_dialed_domain_reply_ports(&self) {
        self.reply_ports.enable();
    }

    fn atomic_datagrams(&self) -> Option<&dyn AtomicDatagrams> {
        Some(self)
    }

    fn carrier_addr(&self) -> Option<std::net::SocketAddr> {
        Some(self.server_addr())
    }
    fn is_interruption(&self, _: &std::io::Error) -> bool {
        false
    }
}

impl AtomicDatagrams for Hy2UdpTransport {
    fn poll_send_batch(
        &self,
        cx: &mut Context<'_>,
        target: SocketAddr,
        domain: Option<&str>,
        payloads: &[&[u8]],
    ) -> Poll<Result<usize, BatchSendError>> {
        self.with_address(target, domain, |addr| {
            self.state.udp_path().poll_applications(
                cx,
                self.session_id,
                payloads,
                wire::udp_header_len(addr),
                MAX_UDP_SIZE,
                |data| {
                    wire::encode_udp_message(self.session_id, self.next_packet(), 0, 1, addr, data)
                        .into()
                },
            )
        })?
    }
}

impl PacketTransport for Hy2UdpTransport {
    fn multi_target(&self) -> Option<&dyn crate::proxy::MultiTargetTransport> {
        Some(self)
    }
    fn max_payload_size(&self) -> u16 {
        MAX_UDP_SIZE as u16
    }

    fn relay_addr(&self) -> SocketAddr {
        self.target
    }
    fn allows_full_cone_replies(&self) -> bool {
        true
    }
    fn quic_path(&self) -> Option<crate::quic::QuicPathRef<'_>> {
        Some(self.state.udp_path())
    }
    fn send_timeout_is_congestion(&self) -> bool {
        true
    }

    fn start_send<'a>(&'a self, send: PacketSend<'a>) -> SendUdpFuture<'a> {
        let (target, domain) = send.target(self.target, self.target_domain());
        self.send_to(target, domain, send.data, send.admitted, send.current)
    }

    fn receive<'a>(&'a self, slots: PacketSlots<'a>) -> RecvUdpFuture<'a> {
        crate::quic::defrag::receive(
            &self.rx,
            &self.backlog,
            slots,
            move |addr, _| {
                addr.reply_peer(self.target_domain(), self.target, &self.reply_ports)
                    .map(Some)
            },
            "hysteria2 packet exceeds buffer",
            move || {
                self.state
                    .udp_path()
                    .demux_closed("hysteria2 connection closed")
            },
        )
    }

    fn receive_backlog(&self) -> bool {
        self.backlog.load(Ordering::Acquire)
    }
}

impl Hy2UdpTransport {
    pub fn server_addr(&self) -> SocketAddr {
        self.state.conn.remote_address()
    }

    fn target_domain(&self) -> Option<&str> {
        self.target_domain_len.map(|len| &self.addr[..len])
    }

    fn with_address<T>(
        &self,
        target: SocketAddr,
        domain: Option<&str>,
        f: impl FnOnce(&str) -> T,
    ) -> io::Result<T> {
        if target == self.target && domain == self.target_domain() {
            return Ok(f(&self.addr));
        }
        let mut address = [0u8; MAX_ADDRESS_LENGTH as usize];
        let mut cursor = io::Cursor::new(address.as_mut_slice());
        if let Some(name) = domain {
            write!(cursor, "{name}:{}", target.port())?;
        } else {
            write!(cursor, "{target}")?;
        }
        let len = cursor.position() as usize;
        Ok(f(
            std::str::from_utf8(&address[..len]).expect("formatted address is UTF-8")
        ))
    }

    fn next_packet(&self) -> u16 {
        self.state.touch();
        self.packet_id
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1)
    }

    fn frames(
        &self,
        target: SocketAddr,
        target_domain: Option<&str>,
        data: &[u8],
    ) -> io::Result<crate::quic::DatagramFrames> {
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
        self.with_address(target, target_domain, |addr| {
            fragment_udp_message(
                self.session_id,
                self.next_packet(),
                addr,
                data,
                max_datagram,
            )
            .map_err(io::Error::other)
        })?
    }

    pub fn send_to<'a>(
        &'a self,
        target: SocketAddr,
        target_domain: Option<&str>,
        data: &[u8],
        admitted: Option<&'a AtomicBool>,
        current: crate::proxy::PacketAuthority<'a>,
    ) -> SendUdpFuture<'a> {
        let result = self.frames(target, target_domain, data);
        match result {
            Ok(frames) => frames.send(
                &self.state.conn,
                &self.state.path_health,
                admitted,
                self.request_observer.as_ref(),
                current,
            ),
            Err(e) => SendUdpFuture::stateful(std::future::ready(Err(e))),
        }
    }
}
