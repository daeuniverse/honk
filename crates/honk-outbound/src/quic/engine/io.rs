use std::{
    io,
    net::{SocketAddr, UdpSocket},
    sync::Arc,
    time::{Duration, Instant},
};

use honk_io::udp::{BackendKind, Buffer, MAX_RECEIVE, MAX_SEND};
use parking_lot::Mutex;
use socket2::SockAddr;
use tokio::io::{Interest, unix::AsyncFd};

use super::{driver::Shared, tx::TxBatch};
use crate::proxy::{
    PacketErrorClass, PacketTransport, QuicSendAttempt, io_packet_rejection, packet_error_class,
};

const MAX_RECV: usize = 64;
const RECV_YIELD_EVERY: usize = 32;

/// Decode returns the logical peer and the in-place plaintext prefix, or drops this datagram.
pub trait UdpFilter: Send + 'static {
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
    filter: Option<Mutex<Box<dyn UdpFilter>>>,
    pub(super) local: SocketAddr,
    #[cfg(test)]
    pub(super) gso_error: Arc<std::sync::atomic::AtomicI32>,
    #[cfg(all(test, feature = "flow-observation"))]
    pub(crate) gate: Option<Arc<crate::quic::testutil::SubmissionGate>>,
}

impl DirectUdp {
    pub(crate) async fn bind(
        peer: SocketAddr,
        filter: Option<Box<dyn UdpFilter>>,
    ) -> io::Result<(Self, crate::util::SocketAdmission)> {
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
        Ok((Self::new(socket, filter)?, admission))
    }

    pub(crate) fn new(socket: UdpSocket, filter: Option<Box<dyn UdpFilter>>) -> io::Result<Self> {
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
            filter: filter.map(Mutex::new),
            local,
            #[cfg(test)]
            gso_error: Default::default(),
            #[cfg(all(test, feature = "flow-observation"))]
            gate: None,
        })
    }

    fn receive_prefix(
        &self,
        slots: &mut [Buffer],
        limit: usize,
        shared: &Shared,
        calls: u64,
    ) -> io::Result<(usize, usize)> {
        let mut decoded: [Option<_>; MAX_RECV] = std::array::from_fn(|_| None);
        let (mut count, mut bytes) = (0, 0);
        let mut tail = None;
        {
            let mut filter = self.filter.as_ref().map(Mutex::lock);
            'batch: for (i, slot) in slots.iter_mut().enumerate() {
                let source = slot.peer();
                for (k, wire) in slot.segments_mut().enumerate() {
                    if count == limit {
                        tail = Some((i, k));
                        break 'batch;
                    }
                    bytes += wire.len();
                    let packet = match filter.as_mut() {
                        Some(f) => f.decode(source, wire),
                        None => Some((source, wire.len())),
                    };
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

    async fn receive(&self, shared: &Shared) -> io::Result<()> {
        let mut slots: [Buffer; MAX_RECEIVE] = std::array::from_fn(|_| Buffer::new(65535));
        let mut turn = 0;
        loop {
            #[cfg(all(test, feature = "flow-observation"))]
            if let Some(g) = &self.gate {
                g.receive().await;
            }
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

    async fn send(
        &self,
        shared: &Shared,
        batch: &mut TxBatch,
        state: &mut TxState,
        n: usize,
    ) -> io::Result<()> {
        let start = batch.next_seg_idx;
        let end = start + n;
        if let Some(filter) = &self.filter {
            let mut filter = filter.lock();
            for (i, seg) in batch.segs[start..end].iter().enumerate() {
                if state.filtered.len() == i {
                    state.filtered.push((seg.info.to, Vec::new()));
                }
                let (dest, wire) = &mut state.filtered[i];
                wire.clear();
                *dest = filter.encode(seg.info.to, &batch.slab[seg.bytes.clone()], wire)?;
            }
        }
        while batch.next_seg_idx < end {
            let i = batch.next_seg_idx;
            let mut parts = [&[][..]; MAX_SEND];
            let (peer, count) = if self.filter.is_some() {
                let rest = &state.filtered[i - start..n];
                let dest = rest[0].0;
                let count = rest.iter().take_while(|(addr, _)| *addr == dest).count();
                for (slot, (_, wire)) in parts.iter_mut().zip(&rest[..count]) {
                    *slot = wire;
                }
                (dest, count)
            } else {
                let segs = &batch.segs[i..end];
                for (slot, seg) in parts.iter_mut().zip(segs) {
                    *slot = &batch.slab[seg.bytes.clone()];
                }
                (segs[0].info.to, segs.len())
            };
            let dest = SockAddr::from(peer);
            let parts = &parts[..count];
            let slab = &batch.slab[batch.segs[i].bytes.start..batch.segs[i + count - 1].bytes.end];
            #[cfg(all(test, feature = "flow-observation"))]
            let confirmed = if let Some(g) = &self.gate {
                let relevant = || {
                    let core = shared.core.lock();
                    batch.segs[i..i + count].iter().any(|s| {
                        batch.ranges[s.stream_ranges.clone()]
                            .iter()
                            .any(|(id, r)| core.receipts.intersects(*id, r))
                    })
                };
                g.submitting(relevant).await
            } else {
                true
            };
            #[cfg(not(all(test, feature = "flow-observation")))]
            let confirmed = true;
            let mut calls = 0;
            let sent = self
                .socket
                .async_io(Interest::WRITABLE, |socket| {
                    calls += 1;
                    if state.gso
                        && count > 1
                        && slab.len() <= if peer.is_ipv4() { 65_507 } else { 65_527 }
                        && let Some(stride) = batch.gso_stride
                    {
                        let result = self.segmented(socket, &dest, slab, stride, &mut state.gso);
                        if !state.gso {
                            calls += 1;
                        } // honk-io already retried with sendmmsg.
                        match result {
                            Err(e)
                                if state.gso
                                    && matches!(
                                        e.raw_os_error(),
                                        Some(
                                            libc::EMSGSIZE
                                                | libc::EIO
                                                | libc::EINVAL
                                                | libc::EOPNOTSUPP
                                        )
                                    ) =>
                            {
                                state.gso = false;
                                calls += 1;
                            }
                            other => return other,
                        }
                    }
                    BackendKind::Epoll.send(socket, &dest, parts, &mut false)
                })
                .await?;
            if sent == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            let bytes = parts[..sent].iter().map(|p| p.len()).sum();
            shared.submitted(batch, sent, confirmed, bytes, calls, state.gso);
        }
        Ok(())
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
                return Err(io::Error::from_raw_os_error(errno));
            }
        }
        BackendKind::Epoll.send_segmented(socket, dest, slab, stride, gso)
    }
}

pub(crate) struct PacketTransportIo {
    transport: Arc<dyn PacketTransport>,
    metrics_enabled: bool,
}

impl PacketTransportIo {
    pub(crate) fn new(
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
        })
    }

    fn fatal(error: io::Error) -> io::Error {
        if let Some(rejection) = io_packet_rejection(&error) {
            return rejection.into();
        }
        let kind = match error.kind() {
            io::ErrorKind::ConnectionReset => io::ErrorKind::ConnectionAborted,
            k => k,
        };
        io::Error::new(kind, crate::SharedError::fanout(error.into()))
    }

    async fn receive(&self, shared: &Shared) -> io::Result<()> {
        let max = usize::from(shared.core.lock().config.max_udp_payload_size);
        let mut buf = vec![0; 65536];
        let full_cone = self.transport.allows_full_cone_replies();
        loop {
            for _ in 0..RECV_YIELD_EVERY {
                let (n, from) = self
                    .transport
                    .recv_packet(&mut buf)
                    .await
                    .map_err(Self::fatal)?;
                if n == 0 || (from != shared.remote && !full_cone) {
                    continue;
                }
                if n > max {
                    return Err(Self::fatal(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "PacketTransport datagram exceeds QUIC receive buffer",
                    )));
                }
                shared.receive(
                    [(
                        &mut buf[..n],
                        quiche::RecvInfo {
                            from: shared.remote,
                            to: shared.local,
                        },
                    )],
                    n,
                    1,
                    1,
                )?;
            }
            tokio::task::yield_now().await;
        }
    }

    async fn send(&self, data: &[u8], first: &mut bool) -> io::Result<bool> {
        let timeout = self.transport.send_timeout().max(Duration::from_millis(1));
        let attempt = QuicSendAttempt::new(self.transport.as_ref());
        let send = if *first {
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
                    Err(Self::fatal(e))
                }
            }
        }
    }
}

pub(super) enum DriverIo {
    Direct(Arc<DirectUdp>),
    Packet(PacketTransportIo),
}

pub(super) struct TxState {
    gso: bool,
    first: bool,
    filtered: Vec<(SocketAddr, Vec<u8>)>,
}

impl DriverIo {
    pub(super) fn supports_gso(&self) -> bool {
        matches!(self, Self::Direct(io) if io.filter.is_none())
    }
    pub(super) fn local(&self, remote: SocketAddr) -> SocketAddr {
        match self {
            Self::Direct(io) => io.local,
            Self::Packet(_) if remote.is_ipv6() => ([0u16; 8], 0).into(),
            Self::Packet(_) => ([0; 4], 0).into(),
        }
    }
    pub(super) async fn receive(&self, shared: &Shared) -> io::Result<()> {
        match self {
            Self::Direct(io) => io.receive(shared).await,
            Self::Packet(io) => io.receive(shared).await,
        }
    }
    pub(super) async fn transmit(&self, shared: &Shared) -> io::Result<()> {
        let mut state = TxState {
            gso: shared.core.lock().gso_enabled,
            first: true,
            filtered: Vec::new(),
        };
        let mut batch = TxBatch::default();
        let mut control = TxBatch::default();
        // A framed carrier admits one packet asynchronously: never queue another encrypted send behind it.
        let limit = if matches!(self, Self::Packet(_)) {
            1
        } else {
            MAX_SEND
        };
        loop {
            let now = Instant::now();
            let (deadline, events, bypass, terminal) = {
                let mut core = shared.core.lock();
                let deadline = core
                    .pack_tx_batch_at(&mut batch, now, limit)
                    .map_err(io::Error::other)?;
                let mut bypass = false;
                if batch
                    .segs
                    .get(batch.next_seg_idx)
                    .is_some_and(|s| s.info.at > now)
                {
                    let mtu = usize::from(core.config.max_udp_payload_size)
                        .max(core.conn.max_send_udp_payload_size());
                    control.slab.resize(mtu, 0);
                    if let Some((n, info)) = core
                        .pack_control_only_at(&mut control.slab, now)
                        .map_err(io::Error::other)?
                    {
                        control.segs.clear();
                        control.next_seg_idx = 0;
                        control.segs.push(super::tx::FlatSegMeta {
                            bytes: 0..n,
                            info,
                            stream_ranges: 0..0,
                        });
                        bypass = true;
                    }
                }
                let events = core.collect_events();
                (deadline, events, bypass, core.close_reason().is_some())
            };
            events.notify();
            let current = if bypass { &mut control } else { &mut batch };
            let n = current.ready_prefix(now).len();
            if n != 0 {
                match self {
                    Self::Direct(io) => io.send(shared, current, &mut state, n).await?,
                    Self::Packet(io) => {
                        for _ in 0..n {
                            let seg = &current.segs[current.next_seg_idx];
                            if seg.info.to != shared.remote {
                                return Err(io::ErrorKind::InvalidInput.into());
                            }
                            let len = seg.bytes.len();
                            let confirmed = io
                                .send(&current.slab[seg.bytes.clone()], &mut state.first)
                                .await?;
                            shared.submitted(
                                current,
                                1,
                                false,
                                if confirmed { len } else { 0 },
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
