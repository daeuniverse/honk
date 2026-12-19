use super::{BackendKind, UdpRxMeta, UdpTxMeta, sys};
use honk_netstack::MemoryReservation;
use socket2::SockAddr;
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroU16;
use std::os::fd::AsFd;
use std::sync::Arc;
use std::time::Instant;

pub const MAX_SEND: usize = honk_netstack::MAX_TX_BURST;
pub const MAX_RECEIVE: usize = 16;

/// Root charge and optional simultaneous ceiling; shared cells retain both until last release.
pub type BufferCharge = (MemoryReservation, Option<MemoryReservation>);

/// Reserve before registration, allocate only after registration succeeds. The owner and
/// every outstanding receive cell keep this one reservation until their storage is gone.
pub struct BatchGrant {
    count: usize,
    capacity: usize,
    credit: BufferCharge,
}

impl BatchGrant {
    pub fn reserve(
        reserve: impl FnOnce(usize) -> Option<BufferCharge>,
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
            .checked_add(size_of::<BufferCharge>() + 2 * size_of::<usize>())?
            .checked_add(owner_bytes)?;
        Some(Self {
            count,
            capacity,
            credit: reserve(bytes)?,
        })
    }

    /// Keep the returned owner credit with the pool's slots, waiters and syscall scratch.
    pub fn allocate(self) -> (Vec<Buffer>, Arc<BufferCharge>) {
        let credit = Arc::new(self.credit);
        let cells = (0..self.count)
            .map(|_| Buffer {
                _credit: Some(Arc::clone(&credit)),
                ..Buffer::new(self.capacity)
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
    pub(super) _credit: Option<Arc<BufferCharge>>,
}

impl Buffer {
    /// Allocate a receive slab outside the Direct UDP budget. It cannot be recycled into a ring.
    pub fn new(capacity: usize) -> Self {
        assert!(capacity > 0 && capacity <= u32::MAX as usize);
        Self {
            data: vec![0; capacity].into_boxed_slice(),
            len: 0,
            offset: 0,
            peer: ([0; 4], 0).into(),
            stride: None,
            invalid: None,
            control: sys::Control::default(),
            #[cfg(target_os = "linux")]
            provided: None,
            _credit: None,
        }
    }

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

    /// The same remaining datagrams as `segments`, borrowed for in-place processing.
    pub fn segments_mut(&mut self) -> impl Iterator<Item = &mut [u8]> {
        let stride = self.stride.map_or(usize::MAX, |s| usize::from(s.get()));
        let mut rest = self
            .invalid
            .is_none()
            .then(|| &mut self.data[self.offset as usize..self.len as usize]);
        std::iter::from_fn(move || {
            let data = rest.take()?;
            let (head, tail) = data.split_at_mut(stride.min(data.len()));
            rest = (!tail.is_empty()).then_some(tail);
            Some(head)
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
    pub fn enable_gro(self, socket: &(impl AsFd + ?Sized)) -> io::Result<()> {
        sys::enable_gro(socket)
    }

    /// Enable ECN and local-destination/interface reporting, including IPv4 on a dual-stack socket.
    pub fn enable_packet_info(self, socket: &(impl AsFd + ?Sized)) -> io::Result<()> {
        sys::enable_packet_info(socket)
    }

    /// GRO-only path: no packet-info socket options or extended metadata output.
    pub fn receive(
        self,
        socket: &(impl AsFd + ?Sized),
        buffers: &mut [Buffer],
    ) -> io::Result<usize> {
        sys::receive::<0>(socket, buffers, &mut [])
    }

    /// Metadata is valid only for the returned prefix and records without `Buffer::invalid`.
    pub fn receive_with_meta(
        self,
        socket: &(impl AsFd + ?Sized),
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
        socket: &(impl AsFd + ?Sized),
        peer: &SockAddr,
        payloads: &[&[u8]],
        gso: &mut bool,
    ) -> io::Result<usize> {
        self.send_reported(socket, peer, payloads, gso)
            .map(|(n, _)| n)
    }

    /// As `send`, reporting whether this prefix used UDP_SEGMENT (not sendmmsg).
    pub fn send_reported(
        self,
        socket: &(impl AsFd + ?Sized),
        peer: &SockAddr,
        payloads: &[&[u8]],
        gso: &mut bool,
    ) -> io::Result<(usize, bool)> {
        sys::send_plain(socket, peer, payloads, gso)
    }

    /// Submit a prefix of a contiguous slab of equal-size datagrams with an optional short tail.
    /// A refused GSO send disables `gso`; advance by the returned datagram count before retrying.
    pub fn send_segmented(
        self,
        socket: &(impl AsFd + ?Sized),
        peer: &SockAddr,
        slab: &[u8],
        segment_size: u16,
        gso: &mut bool,
    ) -> io::Result<usize> {
        sys::send_segmented(socket, peer, slab, segment_size, gso)
    }

    /// Substitute the UDP_SEGMENT syscall error while keeping the actual fallback send.
    #[cfg(any(test, feature = "test-support"))]
    pub fn send_segmented_with_error(
        self,
        socket: &(impl AsFd + ?Sized),
        peer: &SockAddr,
        slab: &[u8],
        segment_size: u16,
        gso: &mut bool,
        errno: i32,
    ) -> io::Result<usize> {
        sys::send_segmented_with(socket, peer, slab, segment_size, gso, |_| {
            Err(io::Error::from_raw_os_error(errno))
        })
    }

    pub fn send_with_meta(
        self,
        socket: &(impl AsFd + ?Sized),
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
