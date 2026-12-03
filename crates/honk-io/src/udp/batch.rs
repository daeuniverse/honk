use super::{BackendKind, UdpRxMeta, UdpTxMeta, sys};
use honk_netstack::{MemoryBudget, MemoryReservation};
use socket2::SockAddr;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::num::NonZeroU16;
use std::sync::Arc;
use std::time::Instant;

pub const MAX_SEND: usize = honk_netstack::MAX_TX_BURST;
pub const MAX_RECEIVE: usize = 8;

/// Reserve before registration, allocate only after registration succeeds. The owner and
/// every outstanding receive cell keep this one reservation until their storage is gone.
pub struct BatchGrant {
    count: usize,
    capacity: usize,
    credit: MemoryReservation,
}

impl BatchGrant {
    pub fn reserve(
        budget: &Arc<MemoryBudget>,
        count: usize,
        capacity: usize,
        owner_bytes: usize,
    ) -> Option<Self> {
        if !(1..=MAX_RECEIVE).contains(&count) || capacity == 0 || capacity > u32::MAX as usize {
            return None;
        }
        let bytes = capacity
            .checked_add(size_of::<Buffer>())?
            .checked_mul(count)?
            .checked_add(sys::BATCH_OVERHEAD)?
            .checked_add(owner_bytes)?;
        Some(Self {
            count,
            capacity,
            credit: budget.reserve(bytes)?,
        })
    }

    /// Keep the returned owner credit with the pool's slots, waiters and syscall scratch.
    pub fn allocate(self) -> (Vec<Buffer>, Arc<MemoryReservation>) {
        let credit = Arc::new(self.credit);
        let cells = (0..self.count)
            .map(|_| Buffer {
                data: vec![0; self.capacity].into_boxed_slice(),
                len: 0,
                offset: 0,
                peer: ([0; 4], 0).into(),
                stride: None,
                invalid: None,
                control: sys::Control::default(),
                #[cfg(target_os = "linux")]
                provided: None,
                _credit: Arc::clone(&credit),
            })
            .collect();
        (cells, credit)
    }
}

/// One reusable slab. Moving a prefetched cell moves its handle, not its payload.
pub struct Buffer {
    pub(super) data: Box<[u8]>,
    pub(super) len: u32,
    pub(super) offset: u32,
    pub(super) peer: SocketAddr,
    pub(super) stride: Option<NonZeroU16>,
    pub invalid: Option<&'static str>,
    pub(super) control: sys::Control<32>,
    #[cfg(target_os = "linux")]
    pub(super) provided: Option<NonZeroU16>,
    pub(super) _credit: Arc<MemoryReservation>,
}

impl Buffer {
    pub fn peer(&self) -> SocketAddr {
        self.peer
    }

    pub fn gro_stride(&self) -> Option<NonZeroU16> {
        self.stride
    }

    fn end(&self, start: u32) -> u32 {
        self.stride.map_or(self.len, |s| {
            start.saturating_add(u32::from(s.get())).min(self.len)
        })
    }

    /// An empty UDP datagram produces exactly one empty slice. Rejected records produce none.
    pub fn segments(&self) -> impl Iterator<Item = &[u8]> {
        let mut next = self.invalid.is_none().then_some(self.offset);
        std::iter::from_fn(move || {
            let start = next?;
            let end = self.end(start);
            next = (end < self.len).then_some(end);
            Some(&self.data[start as usize..end as usize])
        })
    }

    /// Unlike `segments`, this counts the current extent even for a rejected record;
    /// `advance` consumes that extent so discards still pay the turn's byte budget.
    pub fn next_len(&self) -> usize {
        (self.end(self.offset) - self.offset) as usize
    }

    pub fn advance(&mut self) -> bool {
        self.offset = self.end(self.offset);
        self.offset == self.len
    }
}

impl BackendKind {
    /// Best-effort GRO is optional; refusal leaves ordinary receives intact.
    pub fn enable_gro(self, socket: &UdpSocket) -> io::Result<()> {
        sys::enable_gro(socket)
    }

    /// Enable ECN and local-destination/interface reporting, including IPv4 on a dual-stack socket.
    pub fn enable_packet_info(self, socket: &UdpSocket) -> io::Result<()> {
        sys::enable_packet_info(socket)
    }

    /// GRO-only path: no packet-info socket options or extended metadata output.
    pub fn receive(self, socket: &UdpSocket, buffers: &mut [Buffer]) -> io::Result<usize> {
        sys::receive::<0>(socket, buffers, &mut [])
    }

    /// Metadata is valid only for the returned prefix and records without `Buffer::invalid`.
    pub fn receive_with_meta(
        self,
        socket: &UdpSocket,
        buffers: &mut [Buffer],
        meta: &mut [UdpRxMeta],
    ) -> io::Result<usize> {
        if meta.len() < buffers.len() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        sys::receive::<{ sys::FULL_CONTROL }>(socket, buffers, meta)
    }

    /// Submit a FIFO prefix to one peer, without copying payloads. `gso` belongs to the flow;
    /// a kernel refusal disables it and retries only uncommitted datagrams.
    pub fn send(
        self,
        socket: &UdpSocket,
        peer: &SockAddr,
        payloads: &[&[u8]],
        gso: &mut bool,
    ) -> io::Result<usize> {
        sys::send_plain(socket, peer, payloads, gso)
    }

    pub fn send_with_meta(
        self,
        socket: &UdpSocket,
        meta: &UdpTxMeta,
        payloads: &[&[u8]],
        gso: &mut bool,
    ) -> io::Result<usize> {
        if meta.not_before.is_some_and(|at| Instant::now() < at) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        sys::send_meta(socket, meta, payloads, gso)
    }
}
