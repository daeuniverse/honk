use super::*;
use crate::proxy::{AtomicDatagrams, MAX_NATIVE_DATAGRAMS as CAP};
use std::cell::RefCell;
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::sync::atomic::Ordering;
use std::task::{Context, Poll, ready};

thread_local! {
    // Frames are borrowed only for one nonblocking syscall, never while waiting for the socket.
    static TX_WIRE: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

impl SsUdpTransport {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn send_segmented(&self, slab: &[u8], stride: u16, gso: &mut bool) -> io::Result<usize> {
        let io = honk_io::udp::BackendKind::Epoll;
        let peer = self.server_addr.into();
        #[cfg(test)]
        if let Some(count) = tests::native::REFUSE_GSO.get() {
            tests::native::REFUSE_GSO.set(Some(count + 1));
            return io.send_segmented_with_error(
                &self.socket,
                &peer,
                slab,
                stride,
                gso,
                libc::EOPNOTSUPP,
            );
        }
        io.send_segmented(&self.socket, &peer, slab, stride, gso)
    }

    fn try_send(
        &self,
        target: SocketAddr,
        domain: Option<&str>,
        payloads: &[&[u8]],
        padding_len: impl Fn(u16, usize) -> usize,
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
                    let width = if cfg!(any(target_os = "linux", target_os = "android")) {
                        CAP
                    } else {
                        1
                    };
                    let mut batch = match &self.crypto {
                        SsUdpCrypto::V2022(s) => Some(s.tx_batch()),
                        SsUdpCrypto::Legacy(_) => None,
                    };
                    for data in payloads.iter().take(width) {
                        let start = buf.len();
                        let result = match (&self.crypto, &mut batch) {
                            (_, Some(seal)) => {
                                let padding = padding_len(target.port(), data.len());
                                seal(buf, socks, padding, data)
                            }
                            (SsUdpCrypto::Legacy(c), None) => c.seal(buf, socks, data),
                            _ => unreachable!(),
                        };
                        match result {
                            Ok(()) => {
                                spans[len] = (start, buf.len());
                                len += 1;
                            }
                            // The caller owns the tail. Surface its first refusal only when it is the head.
                            Err(_) if len != 0 => break,
                            Err(error) => return Err(error),
                        }
                    }
                    drop(batch);
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    if len > 1
                        && !self.gso_refused.load(Ordering::Relaxed)
                        && spans[len - 1].1 <= 65_507
                        && spans[..len].iter().all(|&(a, b)| b - a == spans[0].1)
                    {
                        let mut gso = true;
                        let result = self.send_segmented(
                            &buf[..spans[len - 1].1],
                            spans[0].1 as u16,
                            &mut gso,
                        );
                        // A concurrent success must not undo a refusal, even if fallback blocked.
                        if !gso {
                            self.gso_refused.store(true, Ordering::Relaxed);
                        }
                        return result;
                    }
                    wire::send(&self.socket, len, |i| {
                        let (start, end) = spans[i];
                        [&buf[start..end]]
                    })
                    .map_err(|e| {
                        crate::socket_error::PhysicalSocketError::annotate(self.server_addr.ip(), e)
                    })
                })
            })
            .map_err(crate::proxy::send_size_refusal)
    }
    pub(super) fn poll_batch(
        &self,
        cx: &mut Context<'_>,
        target: SocketAddr,
        domain: Option<&str>,
        payloads: &[&[u8]],
        padding_len: impl Fn(u16, usize) -> usize + Copy,
    ) -> Poll<Result<usize, crate::proxy::BatchSendError>> {
        assert!(!payloads.is_empty());
        loop {
            ready!(self.socket.poll_send_ready(cx))?;
            match self.try_send(target, domain, payloads, padding_len) {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                result => return Poll::Ready(result.map_err(Into::into)),
            }
        }
    }
}

impl AtomicDatagrams for SsUdpTransport {
    fn poll_send_batch(
        &self,
        cx: &mut Context<'_>,
        target: SocketAddr,
        domain: Option<&str>,
        payloads: &[&[u8]],
    ) -> Poll<Result<usize, crate::proxy::BatchSendError>> {
        self.poll_batch(cx, target, domain, payloads, Ss2022UdpSession::padding_len)
    }
}
