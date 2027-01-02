use std::{
    io,
    net::{SocketAddr, UdpSocket},
    sync::Arc,
    time::{Duration, Instant},
};

#[cfg(any(target_os = "linux", target_os = "android"))]
use honk_io::{
    reactor::Interest,
    udp::{BackendKind, MAX_SEND, ReceiveBatch},
};
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const MAX_SEND: usize = 32;
use parking_lot::Mutex;

use super::config::{DEFAULT_RECV_UDP_PAYLOAD_SIZE, DEFAULT_SEND_UDP_PAYLOAD_SIZE, PacketMtu};
use super::{core::QuicConnCore, driver::Shared, tx::TxBatch};
use crate::proxy::{
    PacketErrorClass, PacketTransport, QuicSendAttempt, io_packet_rejection, packet_error_class,
};
use crate::socket_error::PhysicalSocketError;

const RECV_YIELD_EVERY: usize = 32;

/// Decode returns the logical peer and the in-place plaintext prefix, or drops this datagram.
pub trait UdpFilter: Send + 'static {
    fn overhead(&self) -> u16 {
        0
    }
    fn encode(
        &mut self,
        peer: SocketAddr,
        packet: &[u8],
        wire: &mut Vec<u8>,
    ) -> io::Result<SocketAddr>;
    fn decode(&mut self, source: SocketAddr, wire: &mut [u8]) -> Option<(SocketAddr, usize)>;
}

pub(crate) struct DirectUdp {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) socket: UdpSocket,
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    socket: tokio::net::UdpSocket,
    // Drop the FD before returning its DNS budget credit.
    pub(crate) credit: Option<tokio::sync::OwnedSemaphorePermit>,
    pub(super) local: SocketAddr,
    #[cfg(all(test, any(target_os = "linux", target_os = "android")))]
    pub(super) gso_error: Arc<std::sync::atomic::AtomicI32>,
    #[cfg(all(test, any(target_os = "linux", target_os = "android")))]
    pub(super) plain_send: Mutex<std::collections::VecDeque<Result<usize, i32>>>,
    #[cfg(all(test, any(target_os = "linux", target_os = "android")))]
    pub(super) before_plain: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

fn wildcard(peer: SocketAddr) -> SocketAddr {
    match peer {
        SocketAddr::V4(_) => ([0; 4], 0).into(),
        SocketAddr::V6(_) => ([0; 8], 0).into(),
    }
}

impl DirectUdp {
    pub(crate) async fn bind(peer: SocketAddr) -> io::Result<(Self, crate::util::SocketAdmission)> {
        let bind = wildcard(peer);
        let (socket, admission) =
            crate::util::marked_udp_socket_with_mark(bind, None, crate::util::bypass_mark())
                .await?;
        Ok((Self::new(socket)?, admission))
    }

    pub(crate) fn new(socket: UdpSocket) -> io::Result<Self> {
        let local = socket.local_addr()?;
        socket.set_nonblocking(true)?;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let _ = BackendKind::Epoll.enable_gro(&socket);
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let socket = tokio::net::UdpSocket::from_std(socket)?;
        Ok(Self {
            socket,
            credit: None,
            local,
            #[cfg(all(test, any(target_os = "linux", target_os = "android")))]
            gso_error: Default::default(),
            #[cfg(all(test, any(target_os = "linux", target_os = "android")))]
            plain_send: Default::default(),
            #[cfg(all(test, any(target_os = "linux", target_os = "android")))]
            before_plain: Default::default(),
        })
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl DirectUdp {
    pub(super) fn send(
        &self,
        shared: &Shared,
        batch: &mut TxBatch,
        state: &mut TxState,
        n: usize,
        closing: bool,
    ) -> io::Result<()> {
        let end = batch.next_seg_idx + n;
        while batch.next_seg_idx < end {
            let i = batch.next_seg_idx;
            let segs = &batch.segs[i..end];
            let peer = state.filtered.get(i).map_or(segs[0].info.to, |p| p.0);
            let mut parts = [&[][..]; MAX_SEND];
            let mut count = 0;
            for (j, seg) in segs.iter().enumerate() {
                parts[j] = match state.filtered.get(i + j) {
                    Some((to, wire)) if *to == peer => wire,
                    Some(_) => break,
                    None => &batch.slab[seg.bytes.clone()],
                };
                count += 1;
            }
            let dest = socket2::SockAddr::from(peer);
            let _submit = shared.submit.lock();
            if !can_submit(&shared.core.lock(), closing) {
                return Ok(());
            }
            let slab = &batch.slab[segs[0].bytes.start..segs[count - 1].bytes.end];
            let v4 = peer.ip().to_canonical().is_ipv4();
            let max = if v4 { 65_507 } else { 65_527 };
            let segment = state.gso && count > 1 && slab.len() <= max;
            let stride = batch.gso_stride.filter(|_| segment);
            let backend = BackendKind::Epoll;
            let socket = &self.socket;
            #[cfg(test)]
            let errno = stride.map_or(0, |_| {
                self.gso_error.swap(0, std::sync::atomic::Ordering::Relaxed)
            });
            // An ACK or PMTU probe already in flight must not consume the stream test barrier.
            #[cfg(test)]
            if batch.stream_data
                && stride.is_none()
                && let Some(hook) = self.before_plain.lock().take()
            {
                hook();
            }
            let result = match stride {
                #[cfg(test)]
                Some(size) if errno != 0 => backend.send_segmented_with_error(
                    socket,
                    &dest,
                    slab,
                    size,
                    &mut state.gso,
                    errno,
                ),
                Some(size) => backend.send_segmented(socket, &dest, slab, size, &mut state.gso),
                None => self.send_plain(&dest, &parts[..count]),
            };
            let plain = stride.is_none() || !state.gso;
            let calls = 1 + u64::from(stride.is_some() && plain);
            let mut core = shared.core.lock();
            let (sent, bytes) = match result {
                Ok(sent) if sent > 0 => (sent, parts[..sent].iter().map(|p| p.len()).sum()),
                Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                    (if plain { 1 } else { count }, 0)
                }
                Err(e) if plain && e.raw_os_error() == Some(libc::EMSGSIZE) => (1, 0),
                other => {
                    core.submitted(batch, 0, 0, calls, state.gso);
                    let e = other.err().unwrap_or(io::ErrorKind::WriteZero.into());
                    return Err(PhysicalSocketError::annotate(peer.ip(), e));
                }
            };
            core.submitted(batch, sent, bytes, calls, state.gso);
        }
        Ok(())
    }

    fn send_plain(&self, dest: &socket2::SockAddr, parts: &[&[u8]]) -> io::Result<usize> {
        #[cfg(test)]
        let parts = match self.plain_send.lock().pop_front() {
            Some(Ok(count)) => &parts[..count],
            Some(Err(errno)) => return Err(io::Error::from_raw_os_error(errno)),
            None => parts,
        };
        BackendKind::Epoll.send(&self.socket, dest, parts, &mut false)
    }
}

pub(super) struct PacketTransportIo {
    transport: Arc<dyn PacketTransport>,
    metrics_enabled: bool,
    pub(super) outer_hop: Option<usize>,
    pub(super) target_domain: Option<Box<str>>,
}

impl PacketTransportIo {
    pub(super) fn new(
        transport: Arc<dyn PacketTransport>,
        remote: SocketAddr,
        metrics_enabled: bool,
    ) -> io::Result<Self> {
        if transport.relay_addr() != remote {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "PacketTransport relay address does not match the QUIC peer",
            ));
        }
        Ok(Self {
            transport,
            metrics_enabled,
            outer_hop: None,
            target_domain: None,
        })
    }

    fn fatal(&self, error: io::Error) -> io::Error {
        if let Some(rejection) = io_packet_rejection(&error) {
            return rejection.into();
        }
        if crate::fault::is_local_refusal(&error) {
            return error;
        }
        let error = match self.outer_hop {
            Some(hop) => crate::proxy::HopIoFailure::io(hop, error, true),
            None => error,
        };
        let kind = match error.kind() {
            io::ErrorKind::ConnectionReset => io::ErrorKind::ConnectionAborted,
            k => k,
        };
        io::Error::new(kind, crate::SharedError::fanout(error.into()))
    }

    async fn send(&self, peer: SocketAddr, data: &[u8], first: &mut bool) -> io::Result<bool> {
        let timeout = self.transport.send_timeout().max(Duration::from_millis(1));
        let attempt = QuicSendAttempt::new(self.transport.as_ref());
        let send = if peer != self.transport.relay_addr() {
            self.transport
                .multi_target()
                .ok_or(io::ErrorKind::Unsupported)?
                .send_to(peer, self.target_domain.as_deref(), data, *first, None)
        } else if *first {
            self.transport.send_packet_confirmed(data)
        } else {
            self.transport.send_packet(data)
        };
        match tokio::time::timeout(timeout, send)
            .await
            .unwrap_or_else(|_| {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "QUIC PacketTransport send deadline exceeded",
                ))
            }) {
            Ok(()) => {
                attempt.success();
                *first = false;
                Ok(true)
            }
            Err(e) => {
                let timeout = e.kind() == io::ErrorKind::TimedOut;
                if timeout {
                    attempt.timeout();
                } else {
                    attempt.failure();
                }
                if packet_error_class(&e) == PacketErrorClass::Congestion
                    || timeout && self.transport.send_timeout_is_congestion()
                {
                    if self.metrics_enabled {
                        crate::quic::metrics::record_transport_tx_drop();
                    }
                    Ok(false)
                } else {
                    Err(self.fatal(e))
                }
            }
        }
    }
}

fn decode(
    filter: Option<&mut Box<dyn UdpFilter>>,
    source: SocketAddr,
    wire: &mut [u8],
) -> Option<(SocketAddr, usize)> {
    filter.map_or(Some((source, wire.len())), |f| f.decode(source, wire))
}

pub(super) struct DriverIo {
    carrier: Carrier,
    filter: Option<Mutex<Box<dyn UdpFilter>>>,
}

enum Carrier {
    Direct(Arc<DirectUdp>),
    Packet(PacketTransportIo),
}

#[derive(Default)]
pub(super) struct TxState {
    gso: bool,
    first: bool,
    filtered: Vec<(SocketAddr, Vec<u8>)>,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pending: Option<(usize, bool)>,
}

impl TxState {
    pub(super) fn new(gso: bool) -> Self {
        Self {
            gso,
            first: true,
            ..Self::default()
        }
    }
}

fn stopping(core: &QuicConnCore) -> bool {
    core.close_reason().is_some()
        || core.conn.local_error().is_some()
        || core.conn.is_closed()
        || core.conn.is_draining()
}

fn can_submit(core: &QuicConnCore, closing: bool) -> bool {
    closing || !stopping(core)
}

pub(super) fn prepare_batch(
    core: &mut QuicConnCore,
    batch: &mut TxBatch,
    now: Instant,
    limit: usize,
) -> quiche::Result<(Option<Instant>, bool)> {
    let closing = stopping(core);
    if closing {
        // Only a fresh local close, not earlier ciphertext, may enter the carrier now.
        batch.next_seg_idx = batch.segs.len();
        if core.conn.local_error().is_none() || core.conn.is_closed() || core.conn.is_draining() {
            return Ok((None, false));
        }
    }
    let deadline = core.pack_tx_batch_at(batch, now, limit)?;
    Ok((deadline, closing && core.conn.is_draining()))
}

impl DriverIo {
    pub(super) fn direct(io: Arc<DirectUdp>) -> Self {
        Self {
            carrier: Carrier::Direct(io),
            filter: None,
        }
    }

    pub(super) fn packet(io: PacketTransportIo) -> Self {
        Self {
            carrier: Carrier::Packet(io),
            filter: None,
        }
    }

    pub(super) fn with_filter(mut self, filter: Option<Box<dyn UdpFilter>>) -> Self {
        self.filter = filter.map(Mutex::new);
        self
    }

    pub(super) fn packet_mtu(&self, budget: Option<u16>) -> Option<PacketMtu> {
        let Carrier::Packet(io) = &self.carrier else {
            return None;
        };
        let max = io.transport.max_payload_size();
        let cap = max.min(DEFAULT_RECV_UDP_PAYLOAD_SIZE);
        let overhead = self.filter.as_ref().map_or(0, |f| f.lock().overhead());
        let limit = |default| budget.unwrap_or(default).min(cap).saturating_sub(overhead);
        let send = limit(DEFAULT_SEND_UDP_PAYLOAD_SIZE);
        // A routed peer can send a 1280-byte handshake before learning our transport parameters.
        let recv = io
            .outer_hop
            .map_or(send, |_| limit(DEFAULT_RECV_UDP_PAYLOAD_SIZE));
        Some(PacketMtu { send, recv })
    }

    pub(super) fn supports_gso(&self) -> bool {
        cfg!(any(target_os = "linux", target_os = "android"))
            && self.udp().is_some()
            && self.filter.is_none()
    }
    pub(super) fn local(&self, remote: SocketAddr) -> SocketAddr {
        self.udp().map_or_else(|| wildcard(remote), |io| io.local)
    }
    pub(super) fn udp(&self) -> Option<&DirectUdp> {
        match &self.carrier {
            Carrier::Direct(io) => Some(io),
            _ => None,
        }
    }

    pub(super) async fn receive(&self, shared: &Shared) -> io::Result<()> {
        let mut buf = vec![0; 65536];
        let max = usize::from(shared.core.lock().max_recv_udp_payload_size);
        let filter = self.filter.as_ref();
        let full =
            matches!(&self.carrier, Carrier::Packet(p) if p.transport.allows_full_cone_replies());
        loop {
            for _ in 0..RECV_YIELD_EVERY {
                let (size, from) = match &self.carrier {
                    Carrier::Packet(p) => {
                        let received = p.transport.recv_packet(&mut buf).await;
                        let got = received.map_err(|e| p.fatal(e))?;
                        if got.0 > buf.len() {
                            return Err(p.fatal(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "PacketTransport datagram exceeds QUIC receive buffer",
                            )));
                        }
                        got
                    }
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    Carrier::Direct(_) => unreachable!(),
                    #[cfg(not(any(target_os = "linux", target_os = "android")))]
                    Carrier::Direct(io) => io.socket.recv_from(&mut buf).await?,
                };
                let wire = &mut buf[..size];
                let decoded = decode(filter.map(Mutex::lock).as_deref_mut(), from, wire);
                let Some((peer, n)) = decoded else { continue };
                let data = wire.get_mut(..n).ok_or(io::ErrorKind::InvalidData)?;
                let matches = match &self.carrier {
                    Carrier::Packet(p) if p.target_domain.is_some() => {
                        peer.port() == shared.remote.port()
                            && (peer == shared.remote || full || filter.is_some())
                    }
                    Carrier::Packet(p) => {
                        peer == shared.remote || p.outer_hop.is_none() && filter.is_none() && full
                    }
                    Carrier::Direct(_) => peer == shared.remote,
                };
                if n > 0 && n <= max && matches {
                    shared.receive(size, 1, 1, |core, now, info| {
                        core.on_recv_batch(now, [(data, info)])
                    })?;
                }
            }
            tokio::task::yield_now().await;
        }
    }

    fn prepare(
        &self,
        shared: &Shared,
        state: &mut TxState,
        batch: &mut TxBatch,
        limit: usize,
    ) -> io::Result<Option<(usize, bool, Option<Instant>)>> {
        let now = Instant::now();
        let (deadline, events, terminal, closing) = {
            let mut core = shared.core.lock();
            #[cfg(any(test, feature = "quic-test-support"))]
            if core.waiters.credit_held && !stopping(&core) {
                return Ok(Some((0, false, None)));
            }
            let (deadline, closing) =
                prepare_batch(&mut core, batch, now, limit).map_err(io::Error::other)?;
            (deadline, core.collect_events(), stopping(&core), closing)
        };
        let deadline = events.more_writable.then_some(now).or(deadline);
        shared.notify(events);
        let ready = batch.ready_prefix(now);
        if ready.is_empty() && terminal {
            return Ok(None);
        }
        if let Some(filter) = self.filter.as_ref().filter(|_| !ready.is_empty()) {
            let mut filter = filter.lock();
            for (i, seg) in (batch.next_seg_idx..).zip(ready) {
                while state.filtered.len() <= i {
                    state.filtered.push((seg.info.to, Vec::new()));
                }
                let (dest, wire) = &mut state.filtered[i];
                wire.clear();
                *dest = filter.encode(seg.info.to, &batch.slab[seg.bytes.clone()], wire)?;
            }
        }
        Ok(Some((ready.len(), closing, deadline)))
    }

    pub(super) async fn transmit(
        &self,
        shared: &Shared,
        (mut state, mut batch): (TxState, TxBatch),
    ) -> io::Result<Option<(TxState, TxBatch, Option<Instant>)>> {
        let mut budget = MAX_SEND;
        while let Some((n, closing, deadline)) = self.prepare(shared, &mut state, &mut batch, 1)? {
            if n == 0 {
                return Ok(Some((state, batch, deadline)));
            }
            if !can_submit(&shared.core.lock(), closing) {
                continue;
            }
            let seg = &batch.segs[batch.next_seg_idx];
            let raw = (seg.info.to, &batch.slab[seg.bytes.clone()]);
            let first = state.filtered.first();
            let (to, data) = first.map_or(raw, |(peer, buf)| (*peer, buf.as_slice()));
            let accepted = match &self.carrier {
                Carrier::Packet(io) => {
                    if seg.info.to != shared.remote {
                        return Err(io::ErrorKind::InvalidInput.into());
                    }
                    io.send(to, data, &mut state.first).await?
                }
                #[cfg(any(target_os = "linux", target_os = "android"))]
                Carrier::Direct(_) => unreachable!(),
                #[cfg(not(any(target_os = "linux", target_os = "android")))]
                Carrier::Direct(io) => loop {
                    io.socket.writable().await?;
                    let _submit = shared.submit.lock();
                    if !can_submit(&shared.core.lock(), closing) {
                        break false;
                    }
                    match io.socket.try_send_to(data, to) {
                        Ok(_) => break true,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                        Err(e)
                            if matches!(e.raw_os_error(), Some(libc::EMSGSIZE | libc::ENOBUFS)) =>
                        {
                            break false;
                        }
                        Err(e) => return Err(PhysicalSocketError::annotate(to.ip(), e)),
                    }
                },
            };
            let bytes = if accepted { data.len() } else { 0 };
            let gso = state.gso;
            shared.core.lock().submitted(&mut batch, 1, bytes, 1, gso);
            budget -= 1;
            tokio::task::consume_budget().await;
            if budget == 0 {
                budget = MAX_SEND;
                tokio::task::yield_now().await;
            }
        }
        Ok(None)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl DriverIo {
    pub(super) fn transmit_direct(
        &self,
        shared: &Shared,
        state: &mut TxState,
        batch: &mut TxBatch,
        writable: bool,
    ) -> io::Result<Option<Interest>> {
        let mut budget = MAX_SEND;
        let mut next = Interest::default();
        while budget > 0 {
            let (end, closing) = match state.pending {
                Some((_, closing)) if !writable && can_submit(&shared.core.lock(), closing) => {
                    break;
                }
                Some(pending) => pending,
                None => match self.prepare(shared, state, batch, budget)? {
                    None => return Ok(None),
                    Some((0, _, pace)) => {
                        next.deadline = pace;
                        break;
                    }
                    Some((n, closing, _)) => (batch.next_seg_idx + n, closing),
                },
            };
            let n = end - batch.next_seg_idx;
            match self.udp().unwrap().send(shared, batch, state, n, closing) {
                Ok(()) => state.pending = None,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    state.pending = Some((end, closing));
                    break;
                }
                Err(e) => return Err(e),
            }
            budget = budget.saturating_sub(n);
        }
        next.writable = state.pending.is_some();
        if budget == 0 {
            next.deadline = Some(Instant::now());
        }
        Ok(Some(next))
    }

    /// A short batch or WouldBlock means drained; a full batch may leave records queued.
    pub(super) fn receive_direct(&self, conn: &Shared, rx: &mut ReceiveBatch) -> io::Result<bool> {
        const MAX_RECV: usize = 64;
        let count = match rx.receive(&self.udp().unwrap().socket) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(true),
            other => other?,
        };
        let mut index = 0;
        let mut skip = 0;
        let mut calls = 1;
        while index < count {
            // ReceiveBatch lends only one record at a time. Decode outside core, then
            // replay the validated lengths under one lock and timestamp for the turn.
            let first = index;
            let head = skip;
            let mut lengths = [0u16; MAX_RECV];
            let mut n = 0;
            let mut bytes = 0;
            let mut codec = self.filter.as_ref().map(Mutex::lock);
            while index < count && n < MAX_RECV {
                let (peer, wires) = rx.buffer_segments_mut(index);
                let mut wires = wires.skip(skip).peekable();
                for wire in wires.by_ref().take(MAX_RECV - n) {
                    bytes += wire.len();
                    if let Some((from, len)) = decode(codec.as_deref_mut(), peer, wire)
                        && from == conn.remote
                    {
                        let data = wire.get(..len).ok_or(io::ErrorKind::InvalidData)?;
                        lengths[n] = data.len() as u16;
                    }
                    n += 1;
                    skip += 1;
                }
                if wires.peek().is_some() {
                    break;
                }
                index += 1;
                skip = 0;
            }
            drop(codec);
            if n == 0 && calls == 0 {
                break;
            }
            conn.receive(bytes, n, std::mem::take(&mut calls), |core, now, info| {
                let mut sizes = lengths[..n].iter();
                for i in first..index + usize::from(skip != 0) {
                    let (_, wires) = rx.buffer_segments_mut(i);
                    let wires = wires.skip(if i == first { head } else { 0 });
                    let valid = wires.zip(&mut sizes).filter(|(_, len)| **len > 0);
                    let packets = valid.map(|(wire, &len)| (&mut wire[..usize::from(len)], info));
                    core.on_recv_batch(now, packets)?;
                }
                Ok(())
            })?;
        }
        Ok(count < rx.len())
    }
}
