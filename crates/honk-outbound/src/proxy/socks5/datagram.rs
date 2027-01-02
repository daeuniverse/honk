use super::*;
use std::task::{Context, Poll};

impl Socks5UdpTransport {
    pub(super) fn check_control(&self, cx: &mut Context<'_>) -> io::Result<()> {
        // Register even when the data socket is idle; check first so a busy relay cannot hide EOF.
        loop {
            match self.control.poll_read_ready(cx) {
                Poll::Pending => return Ok(()),
                Poll::Ready(r) => r?,
            }
            match check_control(self.control.try_read(&mut [0])) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                result => return result,
            }
        }
    }
}
pub(in crate::proxy) fn check_control(result: io::Result<usize>) -> io::Result<()> {
    match result? {
        0 => Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "SOCKS5 UDP control connection closed",
        )),
        _ => Err(Socks5UdpCodec::invalid_packet(
            "SOCKS5 UDP control connection sent unexpected data",
        )),
    }
}
impl Socks5UdpCodec {
    pub(in crate::proxy) fn send(
        &self,
        socket: &wire::Raw,
        target: SocketAddr,
        domain: Option<&str>,
        payloads: &[&[u8]],
    ) -> io::Result<usize> {
        use crate::proxy::addr::{MAX_SOCKS_ADDR_LEN, dialed_name, encode_socks_addr};
        let mut h = [0; 3 + MAX_SOCKS_ADDR_LEN];
        let domain = dialed_name(self.target_domain.as_deref(), domain);
        let n = encode_socks_addr(target, domain, h.last_chunk_mut().unwrap())?;
        let header = &h[..3 + n];
        let annotate = |e| crate::socket_error::PhysicalSocketError::annotate(self.relay.ip(), e);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if payloads.len() > 1 && !self.gso_refused.load(Ordering::Relaxed) {
            let stride = header.len() + payloads[0].len();
            let count = payloads
                .iter()
                .take((65_507 / stride).min(honk_io::udp::MAX_GSO_SEGMENTS))
                .take_while(|p| p.len() == payloads[0].len())
                .count();
            if count > 1 {
                return wire::TX_WIRE.with_borrow_mut(|buf| {
                    buf.clear();
                    for p in &payloads[..count] {
                        buf.extend_from_slice(header);
                        buf.extend_from_slice(p);
                    }
                    wire::segmented(socket, self.relay, buf, stride, &self.gso_refused)
                        .map_err(annotate)
                });
            }
        }
        wire::send(socket, payloads.len(), |i| [header, payloads[i]]).map_err(annotate)
    }
}
impl AtomicDatagrams for Socks5UdpTransport {
    fn poll_send_batch(
        &self,
        cx: &mut Context<'_>,
        target: SocketAddr,
        domain: Option<&str>,
        payloads: &[&[u8]],
    ) -> Poll<Result<usize, crate::proxy::BatchSendError>> {
        assert!(!payloads.is_empty());
        wire::poll_send(&self.socket, cx, |socket| {
            self.codec.send(socket, target, domain, payloads)
        })
    }
}
