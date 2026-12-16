//! One AF_XDP socket and ledger owner. CQ returns retained outputs, not delivery receipts.
//!
//! UMEM and its reservation survive in-process close/drop. Outstanding RX custody and TX
//! sidecars also survive drop: socket close is not a completion or deferred-DMA-release fence.

use std::alloc::Layout;
use std::cell::Cell;
use std::fmt;
use std::io;
use std::mem::ManuallyDrop;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::sync::Arc;

use honk_datapath::buffer::{
    DrainState, FrameConfig, FrameLease, FrameLedger, LedgerError, OutstandingTx, TxClass,
};
use honk_netstack::{MemoryBudget, MemoryReservation};

#[path = "ring.rs"]
mod ring;
mod rx;
#[cfg(test)]
mod tests;
mod tx;

pub use ring::PortBudget;
use ring::{Descriptor, Rings, Umem};
use rx::RetainedRxSlots;
#[cfg(test)]
use rx::{NO_RX_SLOT, RetainedRxSlot, RxPhase};
pub use rx::{RetainedRxHandle, RetainedRxIdentity, RxCompletion, RxDisposition};
use tx::Sidecar;
#[cfg(test)]
use tx::TxReservation;
pub use tx::{GeneratedTx, TxFrame, TxSink};

/// Boundary at which this port must recheck outstanding TX wakeups.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TxBatchWake {
    Immediate,
    DeferUnchanged,
    Settle,
}

#[derive(Default)]
enum Permission {
    #[default]
    Active,
    Until(std::time::Instant),
    Revoked,
}

/// Shared by the sockets of one owner. Revocation waits only for actual wakeup I/O.
#[derive(Default)]
pub struct KickGate {
    permission: std::sync::Mutex<Permission>,
    #[cfg(test)]
    before_syscall: std::sync::OnceLock<(std::sync::Barrier, std::sync::Barrier)>,
}

impl KickGate {
    fn lock(&self) -> std::sync::MutexGuard<'_, Permission> {
        self.permission
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub fn until(&self, deadline: std::time::Instant) {
        let mut state = self.lock();
        if matches!(*state, Permission::Active) {
            *state = Permission::Until(deadline);
        }
    }

    pub fn revoke(&self) {
        *self.lock() = Permission::Revoked;
    }

    pub fn acknowledge(&self) -> bool {
        let mut state = self.lock();
        if !matches!(*state, Permission::Until(at) if std::time::Instant::now() < at) {
            return false;
        }
        *state = Permission::Revoked;
        true
    }

    pub fn with_kick(
        &self,
        allow_active: bool,
        issue: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let state = self.lock();
        if match *state {
            Permission::Active => allow_active,
            Permission::Until(at) => std::time::Instant::now() < at,
            Permission::Revoked => false,
        } {
            #[cfg(test)]
            if let Some((entered, release)) = self.before_syscall.get() {
                entered.wait();
                release.wait();
            }
            issue()?;
        }
        Ok(())
    }
}

pub const FRAME_SIZE: usize = 4096;
pub const MAX_SEGMENTS: usize = 18;
pub const METADATA_SIZE: usize = 32;
pub const TX_METADATA_LEN: usize = 32;

pub fn tx_metadata_fits(mtu: u32, l2_len: usize) -> bool {
    l2_len
        .checked_add(mtu as usize)
        .is_some_and(|n| n <= FRAME_SIZE - TX_METADATA_LEN)
}

#[derive(Clone, Copy)]
pub enum TxChecksumRequest {
    Disabled,
    Advertised,
    #[cfg(test)]
    CopyWitness,
}

impl TxChecksumRequest {
    fn attempt(self, mode: BindMode, mtu: u32) -> bool {
        tx_metadata_fits(mtu, 22)
            && match self {
                Self::Disabled => false,
                Self::Advertised => mode == BindMode::ZeroCopy,
                #[cfg(test)]
                Self::CopyWitness => mode == BindMode::Copy,
            }
    }
}

/// Address convention fixed by the successful UMEM registration, independent of realm capabilities.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TxRegistration {
    Disabled,
    Registered,
    Fallback(i32),
}

impl TxRegistration {
    pub fn metadata_len(self) -> usize {
        if self == Self::Registered {
            TX_METADATA_LEN
        } else {
            0
        }
    }
}

pub(crate) fn rx_frame_capacity(metadata_len: usize) -> io::Result<usize> {
    if !matches!(metadata_len, 0 | 32 | 64 | 128) {
        return Err(invalid_config(
            "RX metadata length must be 0, 32, 64, or 128",
        ));
    }
    Ok(FRAME_SIZE - 256 - metadata_len)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindMode {
    ZeroCopy,
    Copy,
}

impl BindMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ZeroCopy => "zerocopy",
            Self::Copy => "copy",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct PortConfig {
    pub rx_frames: usize,
    pub control_frames: usize,
    pub bulk_frames: usize,
    pub ring_size: u32,
}

impl PortConfig {
    pub fn tx_enabled(self) -> bool {
        self.control_frames != 0 || self.bulk_frames != 0
    }

    pub fn rx_only(rx_frames: usize, ring_size: u32) -> Self {
        Self {
            rx_frames,
            control_frames: 0,
            bulk_frames: 0,
            ring_size,
        }
    }

    pub(crate) fn covers(self, segments: usize) -> bool {
        segments <= MAX_SEGMENTS
            && segments <= self.rx_frames
            && segments <= self.ring_size as usize
            && (!self.tx_enabled() || segments <= self.control_frames.min(self.bulk_frames))
    }

    fn cq_size(self) -> u32 {
        if self.tx_enabled() {
            self.ring_size
        } else {
            ring::RX_ONLY_CQ_RING_SIZE
        }
    }

    pub fn umem_bytes(self) -> io::Result<usize> {
        self.rx_frames
            .checked_add(self.control_frames)
            .and_then(|n| n.checked_add(self.bulk_frames))
            .and_then(|n| n.checked_mul(FRAME_SIZE))
            .filter(|&n| n <= isize::MAX as usize && u64::try_from(n).is_ok())
            .ok_or_else(|| invalid_config("UMEM extent overflow"))
    }

    pub fn validate(self) -> io::Result<()> {
        if self.rx_frames == 0 || (self.control_frames == 0) != (self.bulk_frames == 0) {
            return Err(invalid_config(
                "AF_XDP needs RX and either both TX classes or neither",
            ));
        }
        if !self.ring_size.is_power_of_two() || self.ring_size > i32::MAX as u32 {
            return Err(invalid_config(
                "ring size must be a power of two below 2^31",
            ));
        }
        let tx_frames = self
            .control_frames
            .checked_add(self.bulk_frames)
            .ok_or_else(|| invalid_config("TX partition extent overflow"))?;
        if tx_frames > self.ring_size as usize {
            return Err(invalid_config(
                "TX class commitments exceed TX/CQ ring capacity",
            ));
        }
        self.umem_bytes()?;
        FrameLedger::<u32>::metadata_bytes(self.frame_config()).map_err(io::Error::other)?;
        RetainedRxSlots::layout(self)?;
        Ok(())
    }

    fn frame_config(self) -> FrameConfig {
        let rx_capacity = self.rx_frames.min(self.ring_size as usize);
        FrameConfig {
            base_address: 0,
            frame_size: FRAME_SIZE,
            rx_frames: self.rx_frames,
            control_frames: self.control_frames,
            bulk_frames: self.bulk_frames,
            fill_capacity: rx_capacity,
            rx_capacity,
            control_descriptors: self.control_frames,
            bulk_descriptors: self.bulk_frames,
            tx_capacity: if self.tx_enabled() {
                self.ring_size as usize
            } else {
                0
            },
            completion_capacity: self.cq_size() as usize,
        }
    }
}

/// Owner-local observations, kept out of the adaptive poller's PortCounters copy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WakeupCounters {
    pub checks: u64,
    pub flag_set: u64,
    pub issued: u64,
    pub gate_suppressed: u64,
    pub eagain: u64,
    pub ebusy: u64,
    pub enobufs: u64,
    pub eintr: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Wakeups {
    pub refill: [WakeupCounters; 2],
    pub rx_batch_exit: [WakeupCounters; 2],
    pub tx_batch_exit: [WakeupCounters; 2],
    pub standalone_or_drain: [WakeupCounters; 2],
}

#[derive(Default)]
struct RxWake {
    attempted: bool,
    retry: bool,
}

#[derive(Clone, Copy)]
enum KickSite {
    Refill,
    RxBatch,
    TxBatch,
    TxAfterRx,
    Standalone,
}

impl Wakeups {
    fn at(&mut self, site: KickSite, tx: bool) -> &mut WakeupCounters {
        let pair = match site {
            KickSite::Refill => &mut self.refill,
            KickSite::RxBatch => &mut self.rx_batch_exit,
            KickSite::TxBatch | KickSite::TxAfterRx => &mut self.tx_batch_exit,
            KickSite::Standalone => &mut self.standalone_or_drain,
        };
        &mut pair[usize::from(tx)]
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TxCounters {
    pub published: u64,
    pub port_would_block: u64,
    /// Unused, actually funded frame reservations; not requested capacity.
    pub burst_empty_or_short_cancelled: u64,
}

fn increment(value: &mut u64) {
    *value = value.saturating_add(1);
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PortCounters {
    pub submitted: u64,
    pub completed: u64,
    /// Complete packets released to the TX producer, independent of descriptor count.
    pub published_packets: u64,
    /// Sticky overflow: publication and DMA ownership cannot be rolled back.
    pub publication_count_unavailable: bool,
    pub rx: u64,
    /// Complete, valid packets dropped above the device MTU plus L2 allowance.
    pub rx_oversize_drops: u64,
    pub fill: u64,
    pub invalid: u64,
    pub rx_kicks: u64,
    pub tx_kicks: u64,
    pub wakeup_errors: u64,
}

impl PortCounters {
    fn published(&mut self) {
        if let Some(next) = self.published_packets.checked_add(1) {
            self.published_packets = next;
        } else {
            self.publication_count_unavailable = true;
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SocketStats {
    pub rx_dropped: u64,
    pub rx_invalid_descs: u64,
    pub tx_invalid_descs: u64,
    pub rx_ring_full: u64,
    pub rx_fill_ring_empty_descs: u64,
    pub tx_ring_empty_descs: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RingSnapshot {
    pub rx_producer: u32,
    pub rx_consumer: u32,
    pub tx_producer: u32,
    pub tx_consumer: u32,
    pub fill_producer: u32,
    pub fill_consumer: u32,
    pub cq_producer: u32,
    pub cq_consumer: u32,
}

#[derive(Debug)]
struct LedgerFault {
    cause: LedgerError,
    op: &'static str,
    slot: Option<(u64, &'static str)>,
    rx_c: u32,
    fill_p: u32,
    fill_c: u32,
    tx_p: u32,
    cq_c: u32,
    submitted: u64,
    completed: u64,
    rx_batch: Option<String>,
}

impl fmt::Display for LedgerFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} op={} ", self.cause, self.op)?;
        match self.slot {
            Some((addr, phase)) => write!(f, "addr={addr:#x} phase={phase}")?,
            None => f.write_str("addr=none phase=unassigned")?,
        }
        write!(
            f,
            " rx_c={} fill_p={} fill_c={} tx_p={} cq_c={} submitted={} completed={}",
            self.rx_c,
            self.fill_p,
            self.fill_c,
            self.tx_p,
            self.cq_c,
            self.submitted,
            self.completed
        )?;
        if let Some(batch) = &self.rx_batch {
            write!(f, " {batch}")?;
        }
        Ok(())
    }
}

impl std::error::Error for LedgerFault {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}

fn invalid_config(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[cold]
fn rx_only_tx() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, "AF_XDP port is RX-only")
}

fn reserve(budget: &Arc<MemoryBudget>, bytes: usize) -> io::Result<MemoryReservation> {
    budget
        .reserve(bytes)
        .ok_or_else(|| io::Error::new(io::ErrorKind::OutOfMemory, "AF_XDP memory budget exhausted"))
}

pub struct Port<L> {
    socket: Option<OwnedFd>,
    kick_gate: Option<Arc<KickGate>>,
    config: PortConfig,
    zerocopy: bool,
    mtu: u32,
    scatter_gather: bool,
    metadata_len: usize,
    tx_registration: TxRegistration,
    umem: Umem,
    rings: Rings,
    ledger: ManuallyDrop<FrameLedger<u32>>,
    retained_rx: RetainedRxSlots,
    sidecar: Sidecar<L>,
    rx_consumer: u32,
    tx_producer: u32,
    tx_unpublished: Cell<bool>,
    tx_cached_consumer: Cell<u32>,
    fill_producer: u32,
    fill_consumer: u32,
    cq_consumer: u32,
    tx_free: [usize; 2],
    closed: Cell<bool>,
    tx_batch_active: bool,
    rx_wake: RxWake,
    counters: PortCounters,
    wakeups: Wakeups,
    tx_counts: [TxCounters; 2],
    _bookkeeping: Option<MemoryReservation>,
}

impl<L> Drop for Port<L> {
    fn drop(&mut self) {
        if self.retained_rx.held == 0
            && self.retained_rx.completions == 0
            && (!self.closed.get() || self.ledger.drain_state().rx_leased == 0)
        {
            // SAFETY: this is the sole ledger owner and all CPU RX custody was relinquished.
            unsafe { ManuallyDrop::drop(&mut self.ledger) };
        } else {
            std::mem::forget(self._bookkeeping.take());
        }
    }
}

impl<L> Port<L> {
    pub fn open(
        ifindex: u32,
        queue: u32,
        mode: BindMode,
        config: PortConfig,
        budget: &Arc<MemoryBudget>,
    ) -> io::Result<Self> {
        Self::open_device(
            ifindex,
            queue,
            mode,
            config,
            1500,
            false,
            METADATA_SIZE,
            TxChecksumRequest::Disabled,
            budget,
        )
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "device-negotiated metadata is not a configurable buffer capacity"
    )]
    pub fn open_device(
        ifindex: u32,
        queue: u32,
        mode: BindMode,
        config: PortConfig,
        mtu: u32,
        scatter_gather: bool,
        metadata_len: usize,
        tx_request: TxChecksumRequest,
        budget: &Arc<MemoryBudget>,
    ) -> io::Result<Self> {
        let capacity = rx_frame_capacity(metadata_len)?;
        if !(68..=65535).contains(&mtu) {
            return Err(invalid_config("unsupported device MTU"));
        }
        let required = (mtu as usize + 22).div_ceil(capacity);
        if required > 1 && !scatter_gather {
            return Err(invalid_config("MTU requires negotiated scatter/gather"));
        }
        config.validate()?;
        if !config.covers(required) {
            return Err(invalid_config(
                "whole-packet commitments cannot cover device MTU",
            ));
        }
        if ifindex == 0 {
            return Err(invalid_config("AF_XDP requires a nonzero ifindex"));
        }
        crate::device::validate_queue(ifindex, queue)?;
        let bookkeeping = reserve(budget, size_of::<Self>() - size_of::<FrameLedger<u32>>())?;
        let retained_rx = RetainedRxSlots::new(config, budget)?;
        let ledger = FrameLedger::new(config.frame_config(), budget).map_err(io::Error::other)?;
        let sidecar = Sidecar::new(config, budget)?;
        let umem = Umem::map(config.umem_bytes()?, budget)?;
        let (socket, rings, zerocopy, tx_registration) = ring::open(
            ifindex,
            queue,
            mode,
            config,
            scatter_gather,
            metadata_len,
            tx_request.attempt(mode, mtu),
            &umem,
            budget,
        )?;
        Ok(Self {
            socket: Some(socket),
            kick_gate: None,
            config,
            zerocopy,
            mtu,
            scatter_gather,
            metadata_len,
            tx_registration,
            umem,
            rings,
            ledger: ManuallyDrop::new(ledger),
            retained_rx,
            sidecar,
            rx_consumer: 0,
            tx_producer: 0,
            tx_unpublished: Cell::new(false),
            tx_cached_consumer: Cell::new(0),
            fill_producer: 0,
            fill_consumer: 0,
            cq_consumer: 0,
            tx_free: [config.control_frames, config.bulk_frames],
            closed: Cell::new(false),
            tx_batch_active: false,
            rx_wake: RxWake::default(),
            counters: PortCounters::default(),
            wakeups: Wakeups::default(),
            tx_counts: Default::default(),
            _bookkeeping: Some(bookkeeping),
        })
    }

    pub fn install_kick_gate(&mut self, gate: Arc<KickGate>) {
        assert!(self.kick_gate.is_none(), "one wakeup authority per Port");
        self.kick_gate = Some(gate);
    }

    pub fn zerocopy(&self) -> bool {
        self.zerocopy
    }

    pub fn tx_registration(&self) -> TxRegistration {
        self.tx_registration
    }

    pub fn config(&self) -> PortConfig {
        self.config
    }

    pub fn umem_bytes(&self) -> usize {
        self.umem.bytes()
    }

    #[cold]
    fn ledger_error(
        &self,
        op: &'static str,
        address: Option<u64>,
        cause: LedgerError,
    ) -> io::Error {
        self.ledger_error_with_batch(op, address, cause, None)
    }

    #[cold]
    fn ledger_error_with_batch(
        &self,
        op: &'static str,
        address: Option<u64>,
        cause: LedgerError,
        rx_batch: Option<String>,
    ) -> io::Error {
        // These are the issuing owner's cursors; rings() and counters() would publish TX.
        io::Error::other(LedgerFault {
            cause,
            op,
            slot: address.map(|a| (a, self.ledger.slot_phase_name(a))),
            rx_c: self.rx_consumer,
            fill_p: self.fill_producer,
            fill_c: self.fill_consumer,
            tx_p: self.tx_producer,
            cq_c: self.cq_consumer,
            submitted: self.counters.submitted,
            completed: self.counters.completed,
            rx_batch,
        })
    }

    fn invalid(&mut self, error: io::Error) -> io::Error {
        increment(&mut self.counters.invalid);
        self.close();
        error
    }

    fn wakeup_result(
        &mut self,
        site: KickSite,
        tx: bool,
        result: io::Result<()>,
    ) -> io::Result<()> {
        match result {
            Ok(()) => Ok(()),
            Err(error) => {
                increment(&mut self.counters.wakeup_errors);
                let edge = self.wakeups.at(site, tx);
                match error.raw_os_error() {
                    Some(libc::EAGAIN) => increment(&mut edge.eagain),
                    Some(libc::EBUSY) => increment(&mut edge.ebusy),
                    Some(libc::ENOBUFS) => increment(&mut edge.enobufs),
                    Some(libc::EINTR) => increment(&mut edge.eintr),
                    _ => {
                        self.close();
                        return Err(error);
                    }
                }
                if !tx {
                    self.rx_wake.retry = true;
                }
                Ok(())
            }
        }
    }

    fn kick_rx(&mut self, site: KickSite) -> io::Result<()> {
        if matches!(site, KickSite::TxAfterRx) && self.rx_wake.attempted {
            return Ok(());
        }
        increment(&mut self.wakeups.at(site, false).checks);
        if !self.rings.fill.needs_wakeup() {
            self.rx_wake.retry = false;
            return Ok(());
        }
        self.rx_wake.attempted = true;
        self.rx_wake.retry = false;
        self.socket_wakeup(site, false)
    }

    fn kick_tx(&mut self, site: KickSite) -> io::Result<()> {
        increment(&mut self.wakeups.at(site, true).checks);
        if !self
            .rings
            .tx
            .as_ref()
            .ok_or_else(rx_only_tx)?
            .needs_wakeup()
        {
            return Ok(());
        }
        self.socket_wakeup(site, true)
    }

    fn socket_wakeup(&mut self, site: KickSite, tx: bool) -> io::Result<()> {
        let edge = self.wakeups.at(site, tx);
        increment(&mut edge.flag_set);
        let mut entered = false;
        let mut issue = || {
            entered = true;
            let count = if tx {
                &mut self.counters.tx_kicks
            } else {
                &mut self.counters.rx_kicks
            };
            increment(count);
            let fd = self
                .socket
                .as_ref()
                .ok_or_else(|| io::Error::from_raw_os_error(libc::EBADF))?
                .as_fd();
            increment(&mut edge.issued);
            if tx {
                ring::kick_tx(fd)
            } else {
                ring::kick_rx(fd)
            }
        };
        let result = match &self.kick_gate {
            Some(gate) => gate.with_kick(!self.closed.get(), issue),
            None => issue(),
        };
        if !entered {
            increment(&mut edge.gate_suppressed);
        }
        self.wakeup_result(site, tx, result)
    }

    /// Reinspect both NEED_WAKEUP flags even when no new descriptors were published.
    pub fn kick(&mut self) -> io::Result<()> {
        self.publish_tx_prefix();
        if !self.config.tx_enabled() {
            return self.kick_rx(KickSite::Standalone);
        }
        let rx = self.kick_rx(KickSite::Standalone);
        let tx = self.kick_tx(KickSite::Standalone);
        rx.and(tx)
    }

    /// Service only TX NEED_WAKEUP after consuming available CQ entries.
    /// Published descriptors awaiting completion remain eligible after [`Self::close`].
    pub fn kick_outstanding_tx(&mut self) -> io::Result<()> {
        self.publish_tx_prefix();
        if self.counters.submitted == self.counters.completed {
            return Ok(());
        }
        self.kick_tx(KickSite::Standalone)
    }

    pub fn outstanding(&self) -> impl Iterator<Item = OutstandingTx<u32>> + '_ {
        self.publish_tx_prefix();
        self.ledger.outstanding_tx()
    }

    pub fn drain_state(&self) -> DrainState {
        self.publish_tx_prefix();
        let mut state = self.ledger.drain_state();
        state.closed |= self.closed.get();
        state.rx_completions = self.retained_rx.completions;
        state
    }

    pub fn close(&mut self) -> DrainState {
        self.closed.set(true);
        self.ledger.close();
        self.drain_state()
    }

    /// Owner-local descriptor counts for failure diagnostics, without publishing a TX batch.
    pub fn tx_descriptor_counts(&self) -> (u64, u64) {
        (self.counters.submitted, self.counters.completed)
    }

    /// Each pair is [RX, TX]. No ring access.
    pub fn wakeups(&self) -> Wakeups {
        self.wakeups
    }

    /// As for `counters`, release any committed producer prefix before observation.
    pub fn tx_counters(&self, class: TxClass) -> TxCounters {
        self.publish_tx_prefix();
        self.tx_counts[tx::class_index(class)]
    }

    pub fn counters(&self) -> PortCounters {
        self.publish_tx_prefix();
        self.counters
    }

    /// Owner-local drop count without publishing a pending TX prefix.
    pub fn rx_oversize_drops(&self) -> u64 {
        self.counters.rx_oversize_drops
    }

    /// RX was published after this owner last consumed the ring.
    pub fn has_pending_rx(&self) -> bool {
        self.rings.rx.producer() != self.rx_consumer
    }

    /// Begin one physical worker turn before servicing this port.
    pub fn begin_turn(&mut self) {
        self.rx_wake.attempted = false;
    }

    /// Retry published TX/CQ work, blocked RX or a transient RX wakeup error.
    /// A populated FILL ring without queued RX is an ordinary idle receive reservation.
    pub fn needs_service_retry(&self) -> bool {
        self.publish_tx_prefix();
        self.counters.submitted != self.counters.completed
            || self
                .rings
                .tx
                .as_ref()
                .is_some_and(|tx| self.tx_producer != tx.consumer())
            || self.has_pending_rx()
            || self.rx_wake.retry
    }

    pub fn stats(&self) -> io::Result<SocketStats> {
        self.publish_tx_prefix();
        self.socket
            .as_ref()
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EBADF))
            .and_then(|fd| ring::stats(fd.as_fd()))
    }

    pub fn rings(&self) -> RingSnapshot {
        self.publish_tx_prefix();
        self.rings.snapshot()
    }

    /// Close only the socket. This does not unmap/refund UMEM or dispose outstanding TX.
    pub fn close_socket(&mut self) {
        self.publish_tx_prefix();
        self.socket.take();
    }
}

impl<L> AsFd for Port<L> {
    /// Panics after close_socket; AsRawFd instead returns -1 for a closed socket.
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.publish_tx_prefix();
        self.socket
            .as_ref()
            .expect("AF_XDP socket is closed")
            .as_fd()
    }
}

impl<L> AsRawFd for Port<L> {
    fn as_raw_fd(&self) -> RawFd {
        self.publish_tx_prefix();
        self.socket.as_ref().map_or(-1, AsRawFd::as_raw_fd)
    }
}
