use crate::udp::{MAX_SEND, UdpTxMeta, sys};
use std::{collections::VecDeque, io, ptr, time::Instant};

/// The box holding these descriptors never moves. Payloads are moved into their final
/// pre-funded allocation *before* taking pointers, including inline payload types.
pub(super) struct SendMsg<P> {
    packets: Vec<P>,
    target: Option<UdpTxMeta>,
    control: sys::Control<{ sys::FULL_CONTROL }>,
    base: usize,
    iov: [libc::iovec; MAX_SEND],
    pub msg: libc::msghdr,
    pub count: usize,
    pub bytes: usize,
    pub result: Option<io::Result<usize>>,
}

impl<P: AsRef<[u8]>> SendMsg<P> {
    pub fn new() -> Self {
        // SAFETY: empty msghdr and iovecs contain no live pointers before preparation.
        let (msg, iov) = unsafe { std::mem::zeroed() };
        Self {
            packets: Vec::with_capacity(MAX_SEND),
            target: None,
            control: Default::default(),
            base: 0,
            iov,
            msg,
            count: 0,
            bytes: 0,
            result: None,
        }
    }

    pub fn stage(
        &mut self,
        meta: UdpTxMeta,
        queue: &mut VecDeque<P>,
        limit: usize,
        gso: bool,
    ) -> io::Result<usize> {
        if self.busy() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if limit == 0 || queue.is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if meta.not_before.is_some_and(|t| t > Instant::now()) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let base = sys::control::encode(&meta, &mut self.control)?;
        let mut n = 1;
        if gso
            && limit > 1
            && meta
                .gso_stride
                .is_none_or(|s| usize::from(s.get()) == queue[0].as_ref().len())
        {
            let mut parts = [&[][..]; MAX_SEND];
            let cap = limit.min(queue.len()).min(MAX_SEND);
            for (s, p) in parts[..cap].iter_mut().zip(queue.iter()) {
                *s = p.as_ref();
            }
            n = honk_netstack::udp_gso_prefix(&parts[..cap], sys::gso_payload_cap(&meta.peer)).0;
        }
        self.target = Some(meta);
        self.base = base;
        self.packets.extend(queue.drain(..n));
        self.prepare(n);
        Ok(n)
    }

    pub fn busy(&self) -> bool {
        !self.packets.is_empty()
    }

    pub fn plain(&mut self) {
        self.prepare(1)
    }

    fn prepare(&mut self, n: usize) {
        let mut end = self.base;
        let mut bytes = 0;
        let target = &self.target.as_ref().unwrap().peer;
        for (i, v) in self.packets.iter().zip(&mut self.iov).take(n) {
            let data = i.as_ref();
            bytes += data.len();
            v.iov_base = data.as_ptr().cast_mut().cast();
            v.iov_len = data.len();
        }
        if n > 1 {
            sys::control::segment(&mut self.control, &mut end, self.iov[0].iov_len as u16);
        }
        self.msg.msg_name = target.as_ptr().cast_mut().cast();
        self.msg.msg_namelen = target.len();
        self.msg.msg_iov = self.iov.as_mut_ptr();
        self.msg.msg_iovlen = n as _;
        self.msg.msg_control = if end == 0 {
            ptr::null_mut()
        } else {
            self.control.bytes.as_mut_ptr().cast()
        };
        self.msg.msg_controllen = end as _;
        self.count = n;
        self.bytes = bytes;
    }

    pub fn done(&mut self, res: i32) {
        self.result = Some(if res < 0 {
            Err(io::Error::from_raw_os_error(-res))
        } else if res as usize != self.bytes {
            Err(io::Error::other("short UDP io_uring submission"))
        } else {
            Ok(self.count)
        });
    }

    pub fn collect(&mut self, q: &mut VecDeque<P>) -> Option<io::Result<usize>> {
        let r = self.result.take()?;
        while let Some(p) = self.packets.pop() {
            q.push_front(p)
        }
        self.target = None;
        Some(r)
    }

    pub fn discard_completed(&mut self) {
        if self.result.take().is_some() {
            self.packets.clear();
            self.target = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mapped_ipv4_gso_prefix_respects_ipv4_payload_limit() {
        let part = &[0; 32_760][..];
        for (address, expected) in [
            ("127.0.0.1:9", 1),
            ("[::ffff:127.0.0.1]:9", 1),
            ("[::1]:9", 2),
        ] {
            let peer = address.parse::<std::net::SocketAddr>().unwrap().into();
            let parts = [part; 2];
            assert_eq!(
                honk_netstack::udp_gso_prefix(&parts, sys::gso_payload_cap(&peer)).0,
                expected
            );
            let mut q = VecDeque::from(parts);
            assert_eq!(
                SendMsg::new()
                    .stage(UdpTxMeta::new(peer), &mut q, 2, true)
                    .unwrap(),
                expected
            );
            assert_eq!(q.len(), 2 - expected);
        }
    }
}
