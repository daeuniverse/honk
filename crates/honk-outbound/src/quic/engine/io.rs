use std::{
    io,
    net::{SocketAddr, UdpSocket},
    sync::Arc,
    time::{Duration, Instant},
};

use honk_io::udp::{BackendKind, Buffer, MAX_SEND};
use parking_lot::Mutex;
use socket2::SockAddr;
use tokio::io::{Interest, unix::AsyncFd};

use super::config::{DEFAULT_RECV_UDP_PAYLOAD_SIZE, DEFAULT_SEND_UDP_PAYLOAD_SIZE, PacketMtu};
use super::{core::QuicConnCore, driver::Shared, tx::TxBatch};
use crate::proxy::{
    PacketErrorClass, PacketTransport, QuicSendAttempt, io_packet_rejection, packet_error_class,
};
use crate::socket_error::{PhysicalSocketError, RaceError};

const RX_MSGS: usize = 8;
const MAX_RECV: usize = 64;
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
    socket: AsyncFd<UdpSocket>,
    // Drop the FD before returning its DNS budget credit.
    pub(crate) credit: Option<tokio::sync::OwnedSemaphorePermit>,
    pub(super) local: SocketAddr,
    #[cfg(test)]
    pub(super) gso_error: Arc<std::sync::atomic::AtomicI32>,
    #[cfg(test)]
    pub(super) plain_send: Mutex<std::collections::VecDeque<Result<usize, i32>>>,
    #[cfg(test)]
    pub(super) before_plain: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl DirectUdp {
    pub(crate) async fn bind(peer: SocketAddr) -> io::Result<(Self, crate::util::SocketAdmission)> {
        let bind = if peer.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        }
        .parse()
        .unwrap();
        let (socket, admission) =
            crate::util::marked_udp_socket_with_mark(bind, None, crate::util::bypass_mark())
                .await?;
        Ok((Self::new(socket)?, admission))
    }

    pub(crate) fn new(socket: UdpSocket) -> io::Result<Self> {
        let local = socket.local_addr()?;
        socket.set_nonblocking(true)?;
        let _ = BackendKind::Epoll.enable_gro(&socket);
        // The concrete std socket owns a stable FD until deregistration; no AsRawFd implementor is accepted.
        #[expect(
            deprecated,
            reason = "Tokio's safe constructor is deprecated for arbitrary AsRawFd, not unsound for this owned std socket"
        )]
        let socket = AsyncFd::new(socket)?;
        Ok(Self {
            socket,
            credit: None,
            local,
            #[cfg(test)]
            gso_error: Default::default(),
            #[cfg(test)]
            plain_send: Default::default(),
            #[cfg(test)]
            before_plain: Default::default(),
        })
    }

    fn receive_prefix(
        &self,
        slots: &mut [Buffer],
        limit: usize,
        shared: &Shared,
        calls: u64,
        filter: Option<&Mutex<Box<dyn UdpFilter>>>,
    ) -> io::Result<(usize, usize)> {
        let mut decoded: [Option<_>; MAX_RECV] = std::array::from_fn(|_| None);
        let (mut count, mut bytes) = (0, 0);
        let mut tail = None;
        {
            let mut filter = filter.map(Mutex::lock);
            'batch: for (i, slot) in slots.iter_mut().enumerate() {
                let source = slot.peer();
                for (k, wire) in slot.segments_mut().enumerate() {
                    if count == limit {
                        tail = Some((i, k));
                        break 'batch;
                    }
                    bytes += wire.len();
                    let packet = decode(filter.as_deref_mut(), source, wire);
                    if let Some((from, len)) = packet
                        && from == shared.remote
                        && len > 0
                    {
                        let data = wire.get_mut(..len).ok_or(io::ErrorKind::InvalidData)?;
                        decoded[count] = Some((
                            data,
                            quiche::RecvInfo {
                                from,
                                to: self.local,
                            },
                        ));
                    }
                    count += 1;
                }
            }
        }
        shared.receive(decoded.into_iter().flatten(), bytes, count, calls)?;
        let used = match tail {
            Some((i, k)) => {
                for _ in 0..k {
                    slots[i].advance();
                }
                i
            }
            None => slots.len(),
        };
        Ok((used, count))
    }

    async fn receive(
        &self,
        shared: &Shared,
        filter: Option<&Mutex<Box<dyn UdpFilter>>>,
    ) -> io::Result<()> {
        let mut slots: [Buffer; RX_MSGS] = std::array::from_fn(|_| Buffer::new(65535));
        let mut turn = 0;
        loop {
            let mut calls = 0;
            let n = self
                .socket
                .async_io(Interest::READABLE, |socket| {
                    calls += 1;
                    BackendKind::Epoll.receive(socket, &mut slots)
                })
                .await?;
            let mut i = 0;
            while i < n {
                let (used, count) = self.receive_prefix(
                    &mut slots[i..n],
                    MAX_RECV - turn,
                    shared,
                    std::mem::take(&mut calls),
                    filter,
                )?;
                i += used;
                turn += count;
                if turn >= MAX_RECV {
                    turn = 0;
                    tokio::task::yield_now().await;
                }
            }
        }
    }

    pub(super) async fn send(
        &self,
        shared: &Shared,
        batch: &mut TxBatch,
        state: &mut TxState,
        n: usize,
        closing: bool,
    ) -> io::Result<()> {
        let start = batch.next_seg_idx;
        let end = start + n;
        while batch.next_seg_idx < end {
            let i = batch.next_seg_idx;
            let (peer, count) = if !state.filtered.is_empty() {
                let rest = &state.filtered[i - start..n];
                let dest = rest[0].0;
                let count = rest.iter().take_while(|(addr, _)| *addr == dest).count();
                (dest, count)
            } else {
                (batch.segs[i].info.to, end - i)
            };
            let dest = SockAddr::from(peer);
            let mut calls = 0;
            let outcome = self
                .socket
                .async_io(Interest::WRITABLE, |socket| {
                    // A retained write can outlive a TX turn and a concurrent close.
                    let _submit = shared.submit.lock();
                    if !can_submit(&shared.core.lock(), closing) {
                        return Ok(false);
                    }
                    let segs = &batch.segs[i..i + count];
                    let mut parts = [&[][..]; MAX_SEND];
                    let parts = &mut parts[..count];
                    if !state.filtered.is_empty() {
                        for (slot, (_, wire)) in parts.iter_mut().zip(&state.filtered[i - start..])
                        {
                            *slot = wire;
                        }
                    } else {
                        for (slot, seg) in parts.iter_mut().zip(segs) {
                            *slot = &batch.slab[seg.bytes.clone()];
                        }
                    }
                    let slab = &batch.slab[segs[0].bytes.start..segs[count - 1].bytes.end];
                    calls += 1;
                    let (result, plain) = if state.gso
                        && count > 1
                        && slab.len()
                            <= if peer.ip().to_canonical().is_ipv4() {
                                65_507
                            } else {
                                65_527
                            }
                        && let Some(stride) = batch.gso_stride
                    {
                        let result = self.segmented(socket, &dest, slab, stride, &mut state.gso);
                        calls += u64::from(!state.gso); // honk-io retried with sendmmsg.
                        (result, !state.gso)
                    } else {
                        (self.send_plain(socket, &dest, parts), true)
                    };
                    let (sent, bytes) = match result {
                        Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                        Ok(sent) => (sent, parts[..sent].iter().map(|p| p.len()).sum()),
                        Err(e) if !plain && e.raw_os_error() == Some(libc::ENOBUFS) => (count, 0),
                        // sendmmsg returns its committed prefix before reporting an error at its head.
                        Err(e)
                            if plain
                                && matches!(
                                    e.raw_os_error(),
                                    Some(libc::EMSGSIZE | libc::ENOBUFS)
                                ) =>
                        {
                            (1, 0)
                        }
                        Err(e) => {
                            state.failure = PhysicalSocketError::from_syscall(peer.ip(), &e);
                            return Err(e);
                        }
                    };
                    shared
                        .core
                        .lock()
                        .submitted(batch, sent, bytes, calls, state.gso);
                    Ok(true)
                })
                .await;
            if !matches!(outcome, Ok(true)) {
                if calls != 0 {
                    shared.core.lock().submitted(batch, 0, 0, calls, state.gso);
                }
                return outcome.map(|_| ());
            }
        }
        Ok(())
    }

    fn send_plain(
        &self,
        socket: &UdpSocket,
        dest: &SockAddr,
        parts: &[&[u8]],
    ) -> io::Result<usize> {
        #[cfg(test)]
        if let Some(hook) = self.before_plain.lock().take() {
            hook();
        }
        #[cfg(test)]
        let parts = match self.plain_send.lock().pop_front() {
            Some(Ok(count)) => &parts[..count],
            Some(Err(errno)) => return Err(io::Error::from_raw_os_error(errno)),
            None => parts,
        };
        BackendKind::Epoll.send(socket, dest, parts, &mut false)
    }

    fn segmented(
        &self,
        socket: &UdpSocket,
        dest: &SockAddr,
        slab: &[u8],
        stride: u16,
        gso: &mut bool,
    ) -> io::Result<usize> {
        #[cfg(test)]
        {
            let errno = self.gso_error.swap(0, std::sync::atomic::Ordering::Relaxed);
            if errno != 0 {
                return BackendKind::Epoll
                    .send_segmented_with_error(socket, dest, slab, stride, gso, errno);
            }
        }
        BackendKind::Epoll.send_segmented(socket, dest, slab, stride, gso)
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

    async fn receive(
        &self,
        shared: &Shared,
        filter: Option<&Mutex<Box<dyn UdpFilter>>>,
    ) -> io::Result<()> {
        let max = usize::from(shared.core.lock().max_recv_udp_payload_size);
        let mut buf = vec![0; 65536];
        let full_cone = self.transport.allows_full_cone_replies();
        loop {
            for _ in 0..RECV_YIELD_EVERY {
                let (n, from) = self
                    .transport
                    .recv_packet(&mut buf)
                    .await
                    .map_err(|e| self.fatal(e))?;
                if n > buf.len() {
                    return Err(self.fatal(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "PacketTransport datagram exceeds QUIC receive buffer",
                    )));
                }
                let wire_len = n;
                let decoded = {
                    let mut codec = filter.map(Mutex::lock);
                    decode(codec.as_deref_mut(), from, &mut buf[..n])
                };
                let Some((peer, n)) = decoded else { continue };
                if n > wire_len {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                let matches = if self.target_domain.is_some() {
                    peer.port() == shared.remote.port()
                        && (peer == shared.remote || full_cone || filter.is_some())
                } else {
                    peer == shared.remote
                        || self.outer_hop.is_none() && filter.is_none() && full_cone
                };
                if n == 0 || n > max || !matches {
                    continue;
                }
                shared.receive(
                    [(
                        &mut buf[..n],
                        quiche::RecvInfo {
                            from: shared.remote,
                            to: shared.local,
                        },
                    )],
                    wire_len,
                    1,
                    1,
                )?;
            }
            tokio::task::yield_now().await;
        }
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
    match filter {
        Some(f) => f.decode(source, wire),
        None => Some((source, wire.len())),
    }
}

pub(super) struct DriverIo {
    carrier: Carrier,
    filter: Option<Mutex<Box<dyn UdpFilter>>>,
}

enum Carrier {
    Direct(Arc<DirectUdp>),
    Packet(PacketTransportIo),
}

pub(super) struct TxState {
    gso: bool,
    first: bool,
    filtered: Vec<(SocketAddr, Vec<u8>)>,
    failure: Option<PhysicalSocketError>,
}

impl TxState {
    pub(super) fn new(gso: bool) -> Self {
        Self {
            gso,
            first: true,
            filtered: Vec::new(),
            failure: None,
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
        let overhead = self.filter.as_ref().map_or(0, |f| f.lock().overhead());
        let cap = io
            .transport
            .max_payload_size()
            .min(DEFAULT_RECV_UDP_PAYLOAD_SIZE)
            .saturating_sub(overhead);
        let limit = |default| budget.unwrap_or(default).min(cap);
        let send = limit(DEFAULT_SEND_UDP_PAYLOAD_SIZE);
        // A routed peer can send a 1280-byte handshake before learning our transport parameters.
        let recv = if io.outer_hop.is_some() {
            limit(DEFAULT_RECV_UDP_PAYLOAD_SIZE)
        } else {
            send
        };
        Some(PacketMtu { send, recv })
    }

    pub(super) fn supports_gso(&self) -> bool {
        matches!(self.carrier, Carrier::Direct(_)) && self.filter.is_none()
    }
    pub(super) fn local(&self, remote: SocketAddr) -> SocketAddr {
        match &self.carrier {
            Carrier::Direct(io) => io.local,
            Carrier::Packet(_) if remote.is_ipv6() => ([0u16; 8], 0).into(),
            Carrier::Packet(_) => ([0; 4], 0).into(),
        }
    }
    pub(super) async fn receive(&self, shared: &Shared) -> io::Result<()> {
        match &self.carrier {
            Carrier::Direct(io) => io.receive(shared, self.filter.as_ref()).await,
            Carrier::Packet(io) => io.receive(shared, self.filter.as_ref()).await,
        }
    }
    pub(super) async fn transmit(&self, shared: &Shared) -> io::Result<()> {
        let mut state = TxState::new(shared.core.lock().gso_enabled);
        let mut batch = TxBatch::default();
        // A framed carrier admits one packet asynchronously: never queue another encrypted send behind it.
        let limit = if matches!(self.carrier, Carrier::Packet(_)) {
            1
        } else {
            MAX_SEND
        };
        loop {
            let now = Instant::now();
            let (deadline, events, terminal, closing) = {
                let mut core = shared.core.lock();
                let (deadline, closing) =
                    prepare_batch(&mut core, &mut batch, now, limit).map_err(io::Error::other)?;
                let events = core.collect_events();
                (deadline, events, stopping(&core), closing)
            };
            if events.more_writable {
                shared.tx_wake.notify_one();
            }
            events.notify();
            let n = batch.ready_prefix(now).len();
            if n != 0 {
                if let Some(filter) = &self.filter {
                    let mut filter = filter.lock();
                    for (i, seg) in batch.ready_prefix(now).iter().enumerate() {
                        if state.filtered.len() == i {
                            state.filtered.push((seg.info.to, Vec::new()));
                        }
                        let (dest, wire) = &mut state.filtered[i];
                        wire.clear();
                        *dest = filter.encode(seg.info.to, &batch.slab[seg.bytes.clone()], wire)?;
                    }
                }
                match &self.carrier {
                    Carrier::Direct(io) => {
                        if let Err(e) = io.send(shared, &mut batch, &mut state, n, closing).await {
                            return Err(match state.failure {
                                Some(fact) => e.with_fact(fact),
                                None => e,
                            });
                        }
                    }
                    Carrier::Packet(io) => {
                        for _ in 0..n {
                            // Once the carrier owns a frame, let its write finish.
                            if !can_submit(&shared.core.lock(), closing) {
                                break;
                            }
                            let seg = &batch.segs[batch.next_seg_idx];
                            if seg.info.to != shared.remote {
                                return Err(io::ErrorKind::InvalidInput.into());
                            }
                            let (to, data) = state.filtered.first().map_or(
                                (seg.info.to, &batch.slab[seg.bytes.clone()]),
                                |(peer, buf)| (*peer, buf.as_slice()),
                            );
                            let len = data.len();
                            let accepted = io.send(to, data, &mut state.first).await?;
                            shared.core.lock().submitted(
                                &mut batch,
                                1,
                                if accepted { len } else { 0 },
                                1,
                                false,
                            );
                        }
                    }
                }
                shared.timer_changed.notify_one();
                tokio::task::consume_budget().await;
                continue;
            }
            if terminal {
                return Ok(());
            }
            shared.timer_changed.notify_one();
            tokio::select! { _ = shared.tx_wake.notified() => (), _ = super::driver::until(deadline) => () }
        }
    }
}
