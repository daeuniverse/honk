use super::*;
use crate::proxy::datagram as wire;
use std::task::{Context, Poll, ready};
use tokio::io::Interest;

impl Socks5UdpTransport {
    fn check_control(&self, cx: &mut Context<'_>) -> io::Result<()> {
        // Register even when the data socket is idle; check first so a busy relay cannot hide EOF.
        loop {
            match self.control.poll_read_ready(cx) {
                Poll::Pending => return Ok(()),
                Poll::Ready(r) => r?,
            }
            match self.control.try_read(&mut [0]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "SOCKS5 UDP control connection closed",
                    ));
                }
                Ok(_) => {
                    return Err(Self::invalid_packet(
                        "SOCKS5 UDP control connection sent unexpected data",
                    ));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            }
        }
    }
    fn with_header<T>(
        &self,
        target: SocketAddr,
        domain: Option<&str>,
        send: impl FnOnce(&[u8]) -> io::Result<T>,
    ) -> io::Result<T> {
        let port = target.port().to_be_bytes();
        if let Some(name) = crate::proxy::addr::dialed_name(self.target_domain.as_deref(), domain) {
            let len = u8::try_from(name.len()).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "SOCKS5 UDP domain exceeds 255 bytes",
                )
            })?;
            let mut h = [0; 262];
            h[3] = ATYP_DOMAIN;
            h[4] = len;
            let end = 5 + name.len();
            h[5..end].copy_from_slice(name.as_bytes());
            h[end..end + 2].copy_from_slice(&port);
            return send(&h[..end + 2]);
        }
        let mut h = [0; 22];
        let end = match target {
            SocketAddr::V4(addr) => {
                h[3] = ATYP_IPV4;
                h[4..8].copy_from_slice(&addr.ip().octets());
                8
            }
            SocketAddr::V6(addr) => {
                h[3] = ATYP_IPV6;
                h[4..20].copy_from_slice(&addr.ip().octets());
                20
            }
        };
        h[end..end + 2].copy_from_slice(&port);
        send(&h[..end + 2])
    }
}
impl NativeDatagrams for Socks5UdpTransport {
    fn poll_send(
        &self,
        cx: &mut Context<'_>,
        target: SocketAddr,
        domain: Option<&str>,
        payloads: &[&[u8]],
    ) -> Poll<io::Result<usize>> {
        assert!(!payloads.is_empty());
        loop {
            ready!(self.socket.poll_send_ready(cx))?;
            match self.with_header(target, domain, |header| {
                self.socket.try_io(Interest::WRITABLE, || {
                    wire::send(&self.socket, payloads.len(), |i| [header, payloads[i]])
                })
            }) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                result => return Poll::Ready(result.map_err(crate::proxy::send_size_refusal)),
            }
        }
    }
    fn receive_backlog(&self) -> bool {
        wire::backlog(&self.socket)
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        slots: &mut [DatagramSlot],
    ) -> Poll<io::Result<usize>> {
        assert!(!slots.is_empty());
        loop {
            self.check_control(cx)?;
            ready!(self.socket.poll_recv_ready(cx))?;
            match self.socket.try_io(Interest::READABLE, || {
                wire::receive(&self.socket, slots, |frame| self.decode(frame))
            }) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                result => return Poll::Ready(result),
            }
        }
    }
}
