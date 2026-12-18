//! A ready run can span several native reads. Only plain Stack output can use USO;
//! physical receipt windows and foreign reply admission remain native-sized.
use super::*;
use honk_netstack::MAX_USO_TX;

pub(in crate::control::udp_endpoint) struct ReplyBurst<T> {
    bytes: Vec<u8>,
    credit: Option<MemoryCharge>,
    staged: Option<(T, SocketAddr, usize)>,
}

impl<T> Default for ReplyBurst<T> {
    fn default() -> Self {
        Self {
            bytes: Vec::new(),
            credit: None,
            staged: None,
        }
    }
}

impl<T> ReplyBurst<T> {
    pub(in crate::control::udp_endpoint) fn pending(&self) -> bool {
        self.staged.is_some()
    }

    pub(in crate::control::udp_endpoint) fn start(
        &mut self,
        pool: &UdpEndpointPool,
        socket: &ReplySocket,
        client: SocketAddr,
        peer: SocketAddr,
        run: &[&[u8]],
        target: impl FnOnce() -> T,
    ) -> bool {
        let size = run[0].len();
        if !(1..=2048).contains(&size)
            || run.iter().any(|p| p.len() != size)
            || socket.packet_source.is_some()
            || !matches!(&socket.socket, ReplySocketFd::Packet(sender) if matches!(sender.physical_scope(client),Ok(None)))
        {
            return false;
        }
        if self.credit.is_none() {
            let Some(credit) = pool.memory_budget.as_ref().and_then(|root| {
                reserve_with_cap(root, pool.live_cap.as_ref(), budget::RECEIVE_BYTES)
            }) else {
                return false;
            };
            self.credit = Some(credit);
            self.bytes.reserve_exact(budget::RECEIVE_BYTES);
        }
        self.bytes.clear();
        for data in run {
            self.bytes.extend_from_slice(data);
        }
        self.staged = Some((target(), peer, size));
        true
    }

    // Leave the first incompatible slot (including a bad range, drop or error) untouched.
    pub(in crate::control::udp_endpoint) fn extend(
        &mut self,
        client: SocketAddr,
        slots: &[DatagramSlot],
    ) -> (usize, bool) {
        let Some((_, peer, size)) = &self.staged else {
            return (0, false);
        };
        let cap =
            (usize::from(u16::MAX) - honk_netstack::wire::ip_header_len(client.is_ipv6()) - 8)
                .min(MAX_USO_TX * size);
        let mut count = 0;
        for slot in slots {
            let Ok(Some((range, next))) = &slot.packet else {
                break;
            };
            if next != peer || range.len() != *size || self.bytes.len() + size > cap {
                break;
            }
            let Some(packet) = slot.wire.get(range.clone()) else {
                break;
            };
            self.bytes.extend_from_slice(packet);
            count += 1;
        }
        (
            count,
            count == slots.len() && self.bytes.len() + size <= cap,
        )
    }

    pub(in crate::control::udp_endpoint) fn take<'a>(
        &'a mut self,
        run: &mut [&'a [u8]; MAX_USO_TX],
    ) -> Option<(T, SocketAddr, usize)> {
        let (target, peer, size) = self.staged.take()?;
        for (out, data) in run.iter_mut().zip(self.bytes.chunks_exact(size)) {
            *out = data;
        }
        Some((target, peer, self.bytes.len() / size))
    }
}

impl ReplyBurst<reply::SourceReplyTarget> {
    // A sibling can keep the owner ready after the staged view loses its tuple.
    pub(super) fn retain_current(&mut self, pool: &UdpEndpointPool, owner: &SourceOwner) -> bool {
        let Some((target, peer, _)) = &self.staged else {
            return false;
        };
        if let reply::SourceReplyTarget::Flow { endpoint, .. } = target
            && owner.is_ready()
            && pool.source_reply_current(owner, *peer, endpoint)
        {
            return true;
        }
        self.staged = None;
        false
    }
}
