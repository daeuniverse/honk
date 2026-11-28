use std::time::Instant;

use parking_lot::Mutex;
use quinn::udp::{RecvMeta, Transmit};
use rand::{Rng, RngExt};
use tokio::io::{Interest, ReadBuf};

use crate::quic::MAX_QUIC_GSO_SEGMENTS;

use super::*;

mod cipher;
#[cfg(target_os = "linux")]
mod linux;

#[cfg(target_os = "linux")]
use linux::BatchIo;

use cipher::Cipher;
pub(super) use cipher::SALAMANDER_SALT_LEN;
#[cfg(test)]
pub(super) use cipher::blake2b256;

pub(super) const SALAMANDER_MIN_PSK_LEN: usize = 4;

#[cfg(test)]
pub(super) fn salamander_seal(password: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = vec![0; SALAMANDER_SALT_LEN + data.len()];
    Cipher::new(password).seal(rand::rng().random::<u64>().to_ne_bytes(), data, &mut out);
    out
}

#[cfg(test)]
pub(super) fn salamander_open(password: &[u8], buf: &mut [u8]) -> Option<usize> {
    Cipher::new(password).open(buf)
}

#[derive(Debug)]
struct Obfuscation {
    cipher: Arc<Cipher>,
    send: Mutex<Vec<u8>>,
}

/// Quinn socket with optional Salamander obfuscation and port hopping.
/// Receive buffers still carry one datagram each; GSO changes only the send path.
#[derive(Debug)]
pub(super) struct Hy2UdpSocket {
    socket: Arc<tokio::net::UdpSocket>,
    obfs: Option<Obfuscation>,
    hop: Option<Mutex<HopState>>,
    #[cfg(target_os = "linux")]
    batch: Option<BatchIo>,
}

impl Hy2UdpSocket {
    fn new(
        ipv6: bool,
        obfs: Option<Arc<Cipher>>,
        hop: Option<(Arc<[u16]>, Duration)>,
        mtu: u16,
    ) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        let batch = BatchIo::new(
            ipv6,
            crate::quic::quic_gso_enabled(mtu),
            wire_mtu(mtu, obfs.is_some()),
        )
        .ok();
        #[cfg(not(target_os = "linux"))]
        let _ = mtu;
        let socket = tokio::net::UdpSocket::from_std(crate::quic::marked_udp_socket(ipv6)?)?;
        Ok(Self::with_socket(
            socket,
            obfs,
            hop,
            #[cfg(target_os = "linux")]
            batch,
        ))
    }

    #[cfg(test)]
    pub(super) fn from_socket(
        socket: tokio::net::UdpSocket,
        password: Option<Arc<[u8]>>,
        hop: Option<(Arc<[u16]>, Duration)>,
        gso: bool,
    ) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        let batch = BatchIo::new(
            socket.local_addr()?.is_ipv6(),
            gso,
            wire_mtu(1252, password.is_some()),
        )
        .ok();
        #[cfg(not(target_os = "linux"))]
        let _ = gso;
        Ok(Self::with_socket(
            socket,
            password.map(|p| Arc::new(Cipher::new(&p))),
            hop,
            #[cfg(target_os = "linux")]
            batch,
        ))
    }

    fn with_socket(
        socket: tokio::net::UdpSocket,
        obfs: Option<Arc<Cipher>>,
        hop: Option<(Arc<[u16]>, Duration)>,
        #[cfg(target_os = "linux")] batch: Option<BatchIo>,
    ) -> Self {
        Self {
            socket: Arc::new(socket),
            obfs: obfs.map(|cipher| Obfuscation {
                cipher,
                send: Mutex::new(Vec::with_capacity(2048)),
            }),
            hop: hop.map(|(ports, interval)| Mutex::new(HopState::new(ports, interval))),
            #[cfg(target_os = "linux")]
            batch,
        }
    }

    fn send(&self, transmit: &Transmit<'_>) -> io::Result<bool> {
        let len = transmit.contents.len();
        let (stride, segments) = match transmit.segment_size {
            Some(0) => return Ok(false),
            Some(stride) if stride < len => (stride, len.div_ceil(stride)),
            _ => (len, 1),
        };
        if segments > 1 && segments > self.max_transmit_segments() {
            return Ok(false);
        }

        self.socket.try_io(Interest::WRITABLE, || {
            let mut wire = transmit.clone();
            if let Some(hop) = &self.hop {
                wire.destination
                    .set_port(hop.lock().port(wire.destination.port()));
            }

            let Some(obfs) = &self.obfs else {
                return self.send_wire(wire);
            };
            let wire_stride = stride + SALAMANDER_SALT_LEN;
            let wire_len = len + segments * SALAMANDER_SALT_LEN;
            let mut buffer = obfs.send.lock();
            if buffer.len() < wire_len {
                buffer.resize(wire_len, 0);
            }
            let buffer = &mut buffer[..wire_len];
            if segments == 1 {
                let salt = rand::rng().random::<u64>().to_ne_bytes();
                obfs.cipher.seal(salt, transmit.contents, buffer);
            } else {
                let mut salts = [[0; SALAMANDER_SALT_LEN]; MAX_QUIC_GSO_SEGMENTS];
                rand::rng().fill_bytes(salts[..segments].as_flattened_mut());
                for ((src, dst), salt) in transmit
                    .contents
                    .chunks(stride)
                    .zip(buffer.chunks_mut(wire_stride))
                    .zip(salts)
                {
                    obfs.cipher.seal(salt, src, dst);
                }
            }
            self.send_wire(Transmit {
                segment_size: (segments > 1).then_some(wire_stride),
                contents: buffer,
                ..wire
            })
        })
    }

    fn send_wire(&self, transmit: Transmit<'_>) -> io::Result<bool> {
        #[cfg(target_os = "linux")]
        if let Some(batch) = &self.batch {
            return batch.send(&self.socket, transmit);
        }
        Ok(socket2::SockRef::from(self.socket.as_ref())
            .send_to(transmit.contents, &transmit.destination.into())?
            == transmit.contents.len())
    }

    fn decode(
        &self,
        buf: &mut [u8],
        mut addr: SocketAddr,
        base_port: Option<u16>,
    ) -> Option<RecvMeta> {
        let len = match &self.obfs {
            Some(obfs) => obfs.cipher.open(buf)?,
            None => buf.len(),
        };
        if len == 0 {
            return None;
        }
        if let Some(port) = base_port {
            addr.set_port(port);
        }
        Some(RecvMeta {
            addr,
            len,
            stride: len,
            ecn: None,
            dst_ip: None,
        })
    }

    fn poll_recv_single(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
        base_port: Option<u16>,
    ) -> Poll<io::Result<usize>> {
        let mut count = 0;
        for _ in 0..bufs.len() {
            let mut read_buf = ReadBuf::new(&mut bufs[count]);
            match self.socket.poll_recv_from(cx, &mut read_buf) {
                Poll::Ready(Ok(addr)) => {
                    if let Some(decoded) = self.decode(read_buf.filled_mut(), addr, base_port) {
                        meta[count] = decoded;
                        count += 1;
                    }
                }
                Poll::Ready(Err(_)) | Poll::Pending if count != 0 => break,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(count))
    }
}

#[cfg(target_os = "linux")]
fn wire_mtu(mtu: u16, obfs: bool) -> usize {
    usize::from(crate::quic::clamp_quic_payload_size(mtu)) + usize::from(obfs) * SALAMANDER_SALT_LEN
}

/// Client-side port hopping state: every `interval` the next outbound
/// batch goes to a random different port from the hopping list (the
/// official client's `hopLoop`; the server side is expected to DNAT the
/// whole range onto its listen port).
#[derive(Debug)]
pub(super) struct HopState {
    ports: Arc<[u16]>,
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
    pub(super) fn new(ports: Arc<[u16]>, interval: Duration) -> Self {
        Self {
            ports,
            interval,
            last_hop: Instant::now(),
            current: None,
            base: None,
        }
    }

    /// Destination port for the next outbound batch. The very first call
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

#[derive(Debug)]
pub(super) struct Hy2UdpPoller {
    socket: Arc<tokio::net::UdpSocket>,
}

impl UdpPoller for Hy2UdpPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.socket.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for Hy2UdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Hy2UdpPoller {
            socket: Arc::clone(&self.socket),
        })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.send(transmit).map(|_| ())
    }

    fn try_send_with_status(&self, transmit: &Transmit<'_>) -> io::Result<bool> {
        self.send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let budget = bufs.len().min(meta.len());
        if budget == 0 {
            return Poll::Ready(Ok(0));
        }
        let bufs = &mut bufs[..budget];
        let meta = &mut meta[..budget];
        let base_port = self.hop.as_ref().and_then(|hop| hop.lock().base_port());

        #[cfg(target_os = "linux")]
        if let Some(batch) = &self.batch {
            loop {
                std::task::ready!(self.socket.poll_recv_ready(cx))?;
                match self
                    .socket
                    .try_io(Interest::READABLE, || batch.recv(&self.socket, bufs, meta))
                {
                    Ok(received) => {
                        let mut count = 0;
                        for i in 0..received {
                            let wire = meta[i];
                            let (prior, current) = bufs.split_at_mut(i);
                            let Some(packet) = current[0].get_mut(..wire.len) else {
                                continue;
                            };
                            if wire.stride != wire.len {
                                continue;
                            }
                            if let Some(decoded) = self.decode(packet, wire.addr, base_port) {
                                if count != i {
                                    let Some(dst) = prior[count].get_mut(..decoded.len) else {
                                        continue;
                                    };
                                    dst.copy_from_slice(&packet[..decoded.len]);
                                }
                                meta[count] = decoded;
                                count += 1;
                            }
                        }
                        return Poll::Ready(Ok(count));
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::Unsupported | io::ErrorKind::PermissionDenied
                        ) =>
                    {
                        break;
                    }
                    Err(error) => return Poll::Ready(Err(error)),
                }
            }
        }
        self.poll_recv_single(cx, bufs, meta, base_port)
    }

    fn max_transmit_segments(&self) -> usize {
        #[cfg(target_os = "linux")]
        if let Some(batch) = &self.batch {
            return batch.max_segments();
        }
        1
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
    /// Salamander adds eight wire bytes, and quic-go can send 1280-byte
    /// handshake packets despite a smaller advertised peer maximum. Giving
    /// Quinn two receive segments enlarges its buffer without raising that
    /// advertised steady-state MTU; each `RecvMeta` still describes one packet.
    fn max_receive_segments(&self) -> usize {
        2
    }

    /// The traffic socket retains its fragmentation settings; reporting `true`
    /// also keeps QUIC MTU discovery off the obfuscated path, where the salt
    /// would skew probe sizes.
    fn may_fragment(&self) -> bool {
        true
    }
}

/// Endpoint factory for hysteria2 QUIC connections with optional salamander
/// obfuscation and/or port hopping (`client.go:275-277`).
pub(super) fn hy2_endpoint_factory(
    obfs: Option<&[u8]>,
    hop: Option<(Arc<[u16]>, Duration)>,
    mtu: u16,
) -> impl Fn(bool) -> io::Result<Endpoint> + Send + Sync + use<> {
    let obfs = obfs.map(|password| Arc::new(Cipher::new(password)));
    move |ipv6| {
        let socket = Arc::new(Hy2UdpSocket::new(ipv6, obfs.clone(), hop.clone(), mtu)?);
        let runtime = quinn::default_runtime()
            .ok_or_else(|| io::Error::other("no async runtime available for QUIC"))?;
        Endpoint::new_with_abstract_socket(
            crate::quic::endpoint_config_with_mtu(mtu)?,
            None,
            socket,
            runtime,
        )
    }
}
