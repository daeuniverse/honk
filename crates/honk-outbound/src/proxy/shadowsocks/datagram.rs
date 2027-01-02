use super::*;
use crate::proxy::{AtomicDatagrams, MAX_NATIVE_DATAGRAMS as CAP};
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use wire::TX_WIRE;

impl SsUdpCodec {
    pub(in crate::proxy) fn try_send(
        &self,
        socket: &wire::Raw,
        target: SocketAddr,
        domain: Option<&str>,
        payloads: &[&[u8]],
        padding_len: impl Fn(u16, usize) -> usize,
    ) -> io::Result<usize> {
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
            let annotate =
                |e| crate::socket_error::PhysicalSocketError::annotate(self.server_addr.ip(), e);
            #[cfg(any(target_os = "linux", target_os = "android"))]
            if len > 1
                && len <= honk_io::udp::MAX_GSO_SEGMENTS
                && !self.gso_refused.load(Ordering::Relaxed)
                && spans[len - 1].1 <= 65_507
                && spans[..len].iter().all(|&(a, b)| b - a == spans[0].1)
            {
                return wire::segmented(
                    socket,
                    self.server_addr,
                    &buf[..spans[len - 1].1],
                    spans[0].1,
                    &self.gso_refused,
                )
                .map_err(annotate);
            }
            wire::send(socket, len, |i| {
                let (start, end) = spans[i];
                [&buf[start..end]]
            })
            .map_err(annotate)
        })
    }
}
impl SsUdpTransport {
    pub(super) fn poll_batch(
        &self,
        cx: &mut Context<'_>,
        target: SocketAddr,
        domain: Option<&str>,
        payloads: &[&[u8]],
        padding_len: impl Fn(u16, usize) -> usize + Copy,
    ) -> Poll<Result<usize, crate::proxy::BatchSendError>> {
        assert!(!payloads.is_empty());
        wire::poll_send(&self.socket, cx, |socket| {
            self.codec
                .try_send(socket, target, domain, payloads, padding_len)
        })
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
