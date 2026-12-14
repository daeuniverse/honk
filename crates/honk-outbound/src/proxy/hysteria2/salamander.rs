use std::time::Instant;

use rand::RngExt;

use super::*;

mod cipher;
use cipher::Cipher;
pub(super) use cipher::SALAMANDER_SALT_LEN;
#[cfg(test)]
pub(super) use cipher::blake2b256;

pub(super) const SALAMANDER_MIN_PSK_LEN: usize = 4;

pub(super) struct Hy2PacketFilter {
    obfs: Option<Cipher>,
    hop: Option<HopState>,
}

impl Hy2PacketFilter {
    pub(super) fn new(obfs: Option<Arc<[u8]>>, hop: Option<(Vec<u16>, Duration)>) -> Self {
        Self {
            obfs: obfs.as_deref().map(Cipher::new),
            hop: hop.map(|(ports, interval)| HopState::new(ports, interval)),
        }
    }
}

impl crate::quic::UdpFilter for Hy2PacketFilter {
    fn overhead(&self) -> u16 {
        if self.obfs.is_some() {
            SALAMANDER_SALT_LEN as u16
        } else {
            0
        }
    }

    fn encode(
        &mut self,
        mut peer: SocketAddr,
        packet: &[u8],
        wire: &mut Vec<u8>,
    ) -> io::Result<SocketAddr> {
        if let Some(hop) = &mut self.hop {
            peer.set_port(hop.port(peer.port()));
        }
        wire.clear();
        if let Some(cipher) = &self.obfs {
            wire.resize(SALAMANDER_SALT_LEN + packet.len(), 0);
            cipher.seal(rand::random(), packet, wire);
        } else {
            wire.extend_from_slice(packet);
        }
        Ok(peer)
    }
    fn decode(&mut self, mut source: SocketAddr, wire: &mut [u8]) -> Option<(SocketAddr, usize)> {
        if let Some(hop) = &self.hop
            && !hop.ports.is_empty()
        {
            hop.ports.binary_search(&source.port()).ok()?;
            if let Some(port) = hop.base_port() {
                source.set_port(port);
            }
        }
        let n = match &self.obfs {
            Some(cipher) => cipher.open(wire)?,
            None => wire.len(),
        };
        Some((source, n))
    }
}

/// Client-side port hopping state: every `interval` the next outbound
/// datagram goes to a random different port from the hopping list (the
/// official client's `hopLoop`; the server side is expected to DNAT the
/// whole range onto its listen port).
#[derive(Debug)]
pub(super) struct HopState {
    ports: Vec<u16>,
    interval: Duration,
    pub(super) last_hop: Instant,
    current: Option<u16>,
    /// The connection's nominal remote port (learned from the first send).
    /// Received packets have their source port rewritten to it: with
    /// server-side DNAT, reply sources are rewritten to the hop port by
    /// conntrack, and QUIC must see a stable peer address (sing-quic's
    /// hopping conn does the same substitution).
    base: Option<u16>,
}

impl HopState {
    pub(super) fn new(mut ports: Vec<u16>, interval: Duration) -> Self {
        ports.sort_unstable();
        Self {
            ports,
            interval,
            last_hop: Instant::now(),
            current: None,
            base: None,
        }
    }

    /// Destination port for the next outbound datagram. The very first call
    /// already hops, so the connection never mixes the base port with the
    /// redirected range.
    pub(super) fn port(&mut self, base: u16) -> u16 {
        if self.ports.is_empty() {
            return base;
        }
        self.base.get_or_insert(base);
        if let Some(current) = self.current
            && self.last_hop.elapsed() < self.interval
        {
            return current;
        }
        let next = if self.ports.len() == 1 {
            self.ports[0]
        } else {
            let mut rng = rand::rng();
            loop {
                let port = self.ports[rng.random_range(0..self.ports.len())];
                if Some(port) != self.current {
                    break port;
                }
            }
        };
        self.current = Some(next);
        self.last_hop = Instant::now();
        next
    }

    /// Nominal remote port for receive-side source rewriting (see above).
    pub(super) fn base_port(&self) -> Option<u16> {
        self.base
    }
}
