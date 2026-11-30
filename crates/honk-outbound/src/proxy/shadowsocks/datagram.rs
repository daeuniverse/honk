use super::*;
use crate::proxy::{DatagramSlot, MAX_NATIVE_DATAGRAMS as CAP, NativeDatagrams};
use std::cell::RefCell;
use std::task::{Context, Poll, ready};

thread_local! {
    // Frames are borrowed only for one nonblocking syscall, never while waiting for the socket.
    static TX_WIRE: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

impl SsUdpTransport {
    pub(super) fn try_send(
        &self,
        target: SocketAddr,
        domain: Option<&str>,
        payloads: &[&[u8]],
    ) -> io::Result<usize> {
        self.socket
            .try_io(Interest::WRITABLE, || {
                let mut addr = [0; MAX_SOCKS_ADDR_LEN];
                let domain = addr::dialed_name(self.target_domain.as_deref(), domain);
                let socks = if target == self.target && domain == self.target_domain.as_deref() {
                    &self.socks[..]
                } else {
                    let n = encode_socks_addr(target, domain, &mut addr)?;
                    &addr[..n]
                };
                TX_WIRE.with_borrow_mut(|buf| {
                    buf.clear();
                    let mut spans = [(0, 0); CAP];
                    let mut len = 0;
                    let width = if cfg!(target_os = "linux") { CAP } else { 1 };
                    for data in payloads.iter().take(width) {
                        let start = buf.len();
                        match self.crypto.seal(buf, socks, target.port(), data) {
                            Ok(()) => {
                                spans[len] = (start, buf.len());
                                len += 1;
                            }
                            // The caller owns the tail. Surface its first refusal only when it is the head.
                            Err(_) if len != 0 => break,
                            Err(error) => return Err(error),
                        }
                    }
                    wire::send(&self.socket, len, |i| {
                        let (start, end) = spans[i];
                        [&buf[start..end]]
                    })
                })
            })
            .map_err(crate::proxy::send_size_refusal)
    }
}

impl NativeDatagrams for SsUdpTransport {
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
            match self.try_send(target, domain, payloads) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                result => return Poll::Ready(result),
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
            ready!(self.socket.poll_recv_ready(cx))?;
            match self.socket.try_io(Interest::READABLE, || {
                wire::receive(&self.socket, slots, |frame| Ok(self.decode(frame)))
            }) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                result => return Poll::Ready(result),
            }
        }
    }
}
