//! Chunk pool and the byte rings that live on it (design §5).
//!
//! Payload reservations are whole chunks; descriptor reservations use their allocated
//! capacity. Each admitted flow reserves its progress floor before using shared space.

use std::collections::VecDeque;
use std::io::{self, IoSlice, IoSliceMut};
use std::sync::Arc;
use std::time::{Duration, Instant};

use honk_quota::{MemoryAccount, MemoryBudget, MemoryReservation};

#[cfg(test)]
thread_local! { static CHARGE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }

/// Endpoint-mode chunk size and the default of a [`Pool`] built without [`Pool::with_chunk`].
pub const CHUNK: usize = 16 * 1024;
/// Transparent-mode default: with many small client flows a 4 KiB chunk keeps the per-flow floor
/// (accounting only, an idle flow holds no chunk) near 9 KiB.
pub const TRANSPARENT_CHUNK: usize = 4 * 1024;
/// Smallest and largest configurable chunk.
pub const MIN_CHUNK: usize = 4 * 1024;
pub const MAX_CHUNK: usize = 64 * 1024;
/// Payload slices a maximum-size (64 KiB) IP packet can span at the smallest chunk, including an
/// unaligned first chunk.
pub const MAX_PARTS: usize = 65536 / MIN_CHUNK + 2;
/// A 64 KiB application loan can start at the last byte of a 4 KiB chunk.
pub(crate) const STREAM_PARTS: usize = 65536 / MIN_CHUNK + 1;

/// What admission reserves for one TCP flow: a TX and an RX chunk and the descriptor floor.
pub const fn floor(chunk: usize) -> usize {
    2 * chunk + super::sent::FLOOR_BYTES
}

/// A configured chunk size, clamped to `[MIN_CHUNK, MAX_CHUNK]`.
pub fn clamp_chunk(chunk: usize) -> usize {
    chunk.clamp(MIN_CHUNK, MAX_CHUNK)
}

/// Transparent pools cap spares by bytes and briefly retain them across drains.
const FREE_CACHE: usize = 256;
const CACHE_GRACE: Duration = Duration::from_millis(100);

fn cache_limit(chunk: usize, transparent: bool) -> usize {
    if transparent {
        FREE_CACHE.min(FREE_CACHE * TRANSPARENT_CHUNK / chunk)
    } else {
        FREE_CACHE
    }
}

/// Chunk-list slots an emptied ring keeps, so a flow draining a few chunks per batch does not
/// reallocate its list each time; a ring that once held a whole window gives the rest back.
const KEEP_SLOTS: usize = 4;

pub(super) const fn index_floor_bytes() -> usize {
    KEEP_SLOTS * (std::mem::size_of::<Chunk>() + std::mem::size_of::<Option<Chunk>>())
}

fn trim<T>(chunks: &mut VecDeque<T>) {
    if chunks.capacity() > KEEP_SLOTS {
        chunks.shrink_to(KEEP_SLOTS);
    }
}

fn index_cells(needed: usize) -> usize {
    needed.max(KEEP_SLOTS).next_power_of_two()
}

fn fund_ring<T>(pool: &mut Pool, reserved: &mut u32, needed: usize, shared_chunks: usize) -> bool {
    let old = (*reserved as usize).max(KEEP_SLOTS);
    let new = if pool.account_indices {
        index_cells(needed).max(old)
    } else {
        old
    };
    if !pool.reserve_storage(shared_chunks * pool.chunk, (new - old) * size_of::<T>()) {
        return false;
    }
    if pool.account_indices {
        *reserved = new as u32;
    }
    true
}

fn materialize_indices<T>(chunks: &mut VecDeque<T>, reserved: u32, needed: usize) {
    if needed > chunks.capacity() && reserved != 0 {
        chunks.reserve_exact(index_cells(needed) - chunks.len());
        assert!(
            chunks.capacity() <= reserved as usize,
            "unfunded ring capacity"
        );
    }
}

fn refund_ring<T>(pool: &mut Pool, reserved: &mut u32, needed: usize, shared_chunks: usize) {
    let mut indices = 0;
    if pool.account_indices {
        let old = (*reserved as usize).max(KEEP_SLOTS);
        let new = index_cells(needed);
        debug_assert!(new <= old);
        indices = (old - new) * size_of::<T>();
        *reserved = new as u32;
    }
    pool.release_storage(shared_chunks * pool.chunk, indices);
}

type Chunk = Box<[u8]>;

// One pre-funded bank per independent device snapshot, not one Arc per
// pool chunk. Its charge follows the last owner, even across Stack drop.
struct Bank {
    chunks: [Chunk; MAX_PARTS],
    _memory: MemoryReservation,
}

/// Immutable payload lifetime independent of ACK, flow or Stack retirement.
pub struct TcpPayload {
    bank: Arc<Bank>,
    pub(crate) owner: Option<crate::FlowId>,
    first: usize,
    pub(crate) len: usize,
    limit: usize,
}

impl TcpPayload {
    pub(crate) fn new(budget: &Arc<MemoryBudget>, chunk: usize, max_len: usize) -> Option<Self> {
        let limit = max_len.min(65535);
        // Both unaligned edges can survive a cumulative ACK or abort.
        let count = (limit + chunk - 1).div_ceil(chunk);
        let bytes = size_of::<Self>() + size_of::<Bank>() + 2 * size_of::<usize>() + count * chunk;
        let memory = budget.reserve(bytes)?;
        Some(Self {
            bank: Arc::new(Bank {
                chunks: std::array::from_fn(|i| {
                    if i < count {
                        vec![0; chunk].into_boxed_slice()
                    } else {
                        Box::default()
                    }
                }),
                _memory: memory,
            }),
            owner: None,
            first: 0,
            len: 0,
            limit,
        })
    }

    pub fn payload_len(&self) -> usize {
        self.len
    }

    pub fn parts<'a, 'b>(&'a self, out: &'b mut [&'a [u8]; MAX_PARTS]) -> &'b [&'a [u8]] {
        let mut offset = self.first;
        let mut left = self.len;
        let mut count = 0;
        while left != 0 {
            let part = &self.bank.chunks[count][offset..];
            let n = left.min(part.len());
            out[count] = &part[..n];
            count += 1;
            left -= n;
            offset = 0;
        }
        &out[..count]
    }
}

pub struct Pool {
    pub(crate) gro: super::GroWindows,
    chunk: usize,
    free: Vec<Chunk>,
    cache_limit: usize,
    cache_clock: Option<Instant>,
    idle_until: Option<Instant>,
    shared_limit: usize,
    shared_used: usize,
    local_release_epoch: u64,
    live: usize,
    metadata: usize,
    total_limit: usize,
    /// Floors and shared reservations. Drop after the cached chunks in `free`.
    account: MemoryAccount<1>,
    account_indices: bool,
    index_held: usize,
}

impl Pool {
    #[cfg(test)]
    pub fn new(shared_limit_chunks: usize) -> Pool {
        Self::with_limits(shared_limit_chunks * CHUNK, usize::MAX)
    }

    pub fn with_limits(shared_limit_bytes: usize, total_limit: usize) -> Pool {
        Pool {
            gro: super::GroWindows::default(),
            chunk: CHUNK,
            free: Vec::new(),
            cache_limit: FREE_CACHE,
            cache_clock: None,
            idle_until: None,
            shared_limit: shared_limit_bytes,
            shared_used: 0,
            local_release_epoch: 0,
            live: 0,
            metadata: 0,
            total_limit,
            account: MemoryAccount::new([None]),
            account_indices: false,
            index_held: 0,
        }
    }

    pub fn with_budget(mut self, budget: Option<Arc<MemoryBudget>>) -> Pool {
        assert_eq!(self.account.bytes(), 0);
        self.account = MemoryAccount::new([budget]);
        self
    }

    pub fn with_index_accounting(mut self) -> Self {
        self.account_indices = true;
        self
    }

    pub fn index_budget(&self) -> Option<&Arc<MemoryBudget>> {
        if self.account_indices {
            self.budget()
        } else {
            None
        }
    }

    pub fn overhead_bound(memory_limit: usize, chunk: usize, transparent: bool) -> Option<usize> {
        if memory_limit > isize::MAX as usize || chunk == 0 {
            return None;
        }
        let cache_chunks = cache_limit(chunk, transparent).min(memory_limit / chunk);
        let cache_bytes = cache_chunks.checked_mul(chunk)?;
        honk_quota::sizing::collection_peak::<Chunk>(FREE_CACHE)?.checked_add(cache_bytes)
    }

    /// Chunk size for every chunk this pool hands out; call before the first allocation.
    pub fn with_chunk(mut self, chunk: usize) -> Pool {
        self.chunk = chunk;
        self
    }

    pub fn with_cache(mut self, transparent: bool, now: Instant) -> Self {
        self.cache_limit = cache_limit(self.chunk, transparent);
        self.cache_clock = transparent.then_some(now);
        self
    }

    // Stamp operations that can return chunks, including rollback in SendSpare::drop.
    pub fn at(&mut self, now: Instant) -> &mut Self {
        if let Some(clock) = &mut self.cache_clock {
            *clock = now;
        }
        self
    }

    pub fn idle_deadline(&self) -> Option<Instant> {
        self.idle_until
    }

    pub fn trim_idle(&mut self) {
        self.free.truncate(1);
        self.idle_until = None;
    }

    pub fn chunk(&self) -> usize {
        self.chunk
    }

    pub fn floor(&self) -> usize {
        floor(self.chunk)
    }

    /// Charges one flow's floor to the process budget (the pool's own floors are carved out of
    /// its limit up front). Pair with `release_floor` when the flow retires.
    pub fn admit_floor(&mut self) -> bool {
        self.charge(self.floor())
    }

    pub fn release_floor(&mut self) {
        self.refund(self.floor());
    }

    fn budget(&self) -> Option<&Arc<MemoryBudget>> {
        self.account.budgets()[0].as_ref()
    }

    fn charge(&mut self, bytes: usize) -> bool {
        if self.budget().is_none() {
            return true;
        }
        #[cfg(test)]
        CHARGE_CALLS.set(CHARGE_CALLS.get() + 1);
        self.account.try_grow(bytes)
    }

    fn refund(&mut self, bytes: usize) {
        if self.budget().is_some() {
            self.account.release(bytes);
        } else if bytes != 0 {
            self.local_release_epoch = self.local_release_epoch.wrapping_add(1);
        }
    }

    pub fn release_epochs(&self) -> (u64, u64) {
        (
            self.budget().map_or(0, |b| b.release_epoch()),
            self.local_release_epoch,
        )
    }

    pub fn reserve(&mut self, chunks: usize) -> bool {
        self.reserve_bytes(chunks * self.chunk)
    }

    pub fn reserve_bytes(&mut self, bytes: usize) -> bool {
        self.reserve_storage(bytes, 0)
    }

    fn reserve_storage(&mut self, payload: usize, indices: usize) -> bool {
        let bytes = payload + indices;
        if payload > self.shared_limit - self.shared_used || (bytes != 0 && !self.charge(bytes)) {
            return false;
        }
        self.shared_used += payload;
        self.index_held += indices;
        true
    }

    pub fn release(&mut self, chunks: usize) {
        self.release_bytes(chunks * self.chunk);
    }

    pub fn release_bytes(&mut self, bytes: usize) {
        debug_assert!(bytes <= self.shared_used);
        self.release_storage(bytes.min(self.shared_used), 0);
    }

    fn release_storage(&mut self, payload: usize, indices: usize) {
        self.shared_used -= payload;
        self.index_held -= indices;
        self.refund(payload + indices);
    }

    pub fn shared_free(&self) -> usize {
        let own = self.shared_limit - self.shared_used;
        self.budget().map_or(own, |b| own.min(b.available())) / self.chunk
    }

    #[cfg(test)]
    pub fn shared_used(&self) -> usize {
        self.shared_used / self.chunk
    }

    pub fn shared_bytes(&self) -> usize {
        self.shared_used
    }

    #[cfg(test)]
    pub fn live_chunks(&self) -> usize {
        self.live
    }

    /// Every reservation, chunk and descriptor charge has been returned.
    #[cfg(feature = "fuzz-checks")]
    pub fn assert_idle(&self) {
        assert_eq!(
            (
                self.shared_used,
                self.live,
                self.metadata,
                self.account.bytes()
            ),
            (0, 0, 0, 0),
            "pool charges leaked"
        );
        assert!(
            self.free.len() <= 1,
            "an idle pool caches one chunk at most"
        );
    }

    /// With a budget, this pool owes exactly its floors and shared reservations.
    #[cfg(feature = "fuzz-checks")]
    pub fn check_held(&self, floors: usize) {
        assert!(self.free.len() <= self.cache_limit);
        assert!(self.free.capacity() <= FREE_CACHE);
        assert!(self.allocated_bytes() <= self.total_limit);
        assert_eq!(
            self.idle_until.is_some(),
            self.live == 0 && self.free.len() > 1
        );
        assert!(floors != 0 || self.free.len() <= 1);
        if self.budget().is_some() {
            assert_eq!(
                self.account.bytes(),
                floors * self.floor() + self.shared_used + self.index_held
            );
        }
    }

    pub fn allocated_bytes(&self) -> usize {
        (self.live + self.free.len()) * self.chunk + self.metadata
    }

    pub fn metadata_grow(&mut self, bytes: usize) {
        self.metadata += bytes;
        self.reclaim_spares();
    }

    fn reclaim_spares(&mut self) {
        while self.allocated_bytes() > self.total_limit && !self.free.is_empty() {
            self.free.pop();
        }
        if self.free.len() <= 1 {
            self.idle_until = None;
        }
        debug_assert!(self.allocated_bytes() <= self.total_limit);
    }

    pub fn metadata_shrink(&mut self, bytes: usize) {
        self.metadata -= bytes;
    }

    pub fn alloc(&mut self) -> Chunk {
        self.idle_until = None;
        self.live += 1;
        self.free
            .pop()
            .unwrap_or_else(|| vec![0u8; self.chunk].into_boxed_slice())
    }

    pub fn free(&mut self, chunk: Chunk) {
        self.live -= 1;
        if self.live == 0 && self.cache_clock.is_none() && !self.free.is_empty() {
            self.trim_idle();
            return;
        }
        if self.free.len() < self.cache_limit {
            self.free.push(chunk);
        }
        if self.allocated_bytes() > self.total_limit {
            self.reclaim_spares();
        }
        if self.live == 0 && self.free.len() > 1 {
            self.idle_until = self.cache_clock.map(|now| now + CACHE_GRACE);
        }
    }
}

/// Bytes from the oldest unacknowledged byte onward.
#[derive(Default)]
pub struct SendRing {
    chunks: VecDeque<Chunk>,
    // Each borrowed slot owns an equal-sized spare. ACK can move start below zero.
    loan: Option<Arc<Bank>>,
    start: i32,
    loan_count: u8,
    head: u16,
    len: u32,
    index_reserved: u32,
}

pub(super) struct SendCursor {
    chunk: usize,
    index: usize,
    offset: usize,
}

// Keep the snapshot cursor inside the original inline ring footprint.
// Only the remainder is stored; advance in usize before reducing it.
const _: () = assert!(MAX_CHUNK - 1 <= u16::MAX as usize && MAX_PARTS <= u8::MAX as usize);

impl SendRing {
    fn loan_end(&self) -> i32 {
        self.start + i32::from(self.loan_count)
    }

    pub fn len(&self) -> usize {
        self.len as usize
    }

    pub fn tail_room(&self, pool: &Pool) -> usize {
        let chunk = pool.chunk();
        if self.chunks.is_empty() {
            chunk
        } else {
            self.chunks.len() * chunk - usize::from(self.head) - self.len as usize
        }
    }

    pub fn can_append(&self, pool: &Pool, bytes: usize) -> bool {
        let chunk = pool.chunk();
        let extra = bytes.saturating_sub(self.tail_room(pool)).div_ceil(chunk);
        let needed = self.chunks.len().max(1) + extra;
        let payload = extra * chunk;
        let indices = if pool.account_indices {
            let old = (self.index_reserved as usize).max(KEEP_SLOTS);
            index_cells(needed).saturating_sub(old) * std::mem::size_of::<Chunk>()
        } else {
            0
        };
        payload <= pool.shared_limit - pool.shared_used
            && pool
                .budget()
                .is_none_or(|budget| payload + indices <= budget.available())
    }

    fn writable_tail(&mut self, offset: usize) {
        if offset != 0
            && let Some(bank) = &self.loan
            && self.loan_end() as usize == self.chunks.len()
        {
            self.loan_count -= 1;
            let old = &bank.chunks[usize::from(self.loan_count)];
            let from = if self.chunks.len() == 1 {
                usize::from(self.head)
            } else {
                0
            };
            self.chunks.back_mut().unwrap()[from..offset].copy_from_slice(&old[from..offset]);
            // The last loan can start after the head, or ACK can move it before zero.
            if self.loan_count == 0 || self.loan_end() <= 0 {
                self.loan = None;
            }
        }
    }

    pub(crate) fn pin(&mut self, off: usize, len: usize, out: &mut TcpPayload) -> bool {
        if len == 0 || len > out.limit || len > self.len().saturating_sub(off) {
            return false;
        }
        let cursor = self.cursor(off);
        let Some(bank) = Arc::get_mut(&mut out.bank) else {
            return false;
        };
        if cursor.chunk != bank.chunks[0].len() {
            return false;
        }
        // A separate embedding can retain multiple snapshots of the same
        // flow. Detach only then. TUN settles its sole bank before each pull.
        if let Some(previous) = self.loan.take() {
            for i in self.start.max(0)..self.loan_end() {
                self.chunks[i as usize]
                    .copy_from_slice(&previous.chunks[(i - self.start) as usize]);
            }
        }
        out.first = cursor.offset;
        out.len = len;
        let count = (cursor.offset + len).div_ceil(cursor.chunk);
        self.start = cursor.index as i32;
        self.loan_count = count as u8;
        for (slot, part) in bank.chunks[..count]
            .iter_mut()
            .zip(self.chunks.range_mut(cursor.index..))
        {
            std::mem::swap(slot, part);
        }
        self.loan = Some(out.bank.clone());
        true
    }

    pub(crate) fn unpin(&mut self, out: &mut TcpPayload) {
        if self
            .loan
            .as_ref()
            .is_some_and(|bank| Arc::ptr_eq(bank, &out.bank))
        {
            self.loan = None;
            let bank = Arc::get_mut(&mut out.bank).expect("exclusive output bank");
            for i in self.start.max(0)..self.loan_end() {
                std::mem::swap(
                    &mut self.chunks[i as usize],
                    &mut bank.chunks[(i - self.start) as usize],
                );
            }
        }
    }

    pub fn write(&mut self, pool: &mut Pool, data: &[u8]) -> usize {
        let chunk = pool.chunk();
        if data.is_empty() {
            return 0;
        }
        let end = usize::from(self.head) + self.len();
        self.writable_tail(end % chunk);
        self.grow_to(pool, (end + data.len()).div_ceil(chunk));
        let mut offset = end % chunk;
        let mut done = 0;
        for part in self.chunks.range_mut(end / chunk..) {
            let n = (chunk - offset).min(data.len() - done);
            part[offset..offset + n].copy_from_slice(&data[done..done + n]);
            done += n;
            offset = 0;
        }
        self.len += done as u32;
        done
    }

    // Fund the replacement before moving either allocation.
    pub(super) fn exchange(&mut self, pool: &mut Pool, bytes: &mut Box<[u8]>, n: usize) -> bool {
        let end = usize::from(self.head) + self.len();
        if bytes.len() != pool.chunk()
            || !end.is_multiple_of(pool.chunk())
            || !self.try_grow(pool, self.chunks.len() + 1)
        {
            return false;
        }
        std::mem::swap(self.chunks.back_mut().unwrap(), bytes);
        self.len += n as u32;
        true
    }

    fn grow_to(&mut self, pool: &mut Pool, needed: usize) {
        let old = self.chunks.len();
        if needed <= old || self.try_grow(pool, needed) || needed == old + 1 {
            return;
        }
        // A refused batch must not strand a funded prefix, including the progress floor.
        for end in old + 1..=needed {
            if !self.try_grow(pool, end) {
                break;
            }
        }
    }

    fn try_grow(&mut self, pool: &mut Pool, needed: usize) -> bool {
        let old = self.chunks.len();
        let shared = (needed - 1) - old.saturating_sub(1);
        if !fund_ring::<Chunk>(pool, &mut self.index_reserved, needed, shared) {
            return false;
        }
        materialize_indices(&mut self.chunks, self.index_reserved, needed);
        for _ in old..needed {
            self.chunks.push_back(pool.alloc());
        }
        true
    }

    pub fn with_spare<const PARTS: usize>(
        &mut self,
        pool: &mut Pool,
        limit: usize,
        fill: impl FnOnce(&mut [IoSliceMut<'_>]) -> io::Result<usize>,
    ) -> Option<io::Result<usize>> {
        let chunk_len = pool.chunk();
        let end = usize::from(self.head) + self.len();
        let (first, mut offset) = (end / chunk_len, end % chunk_len);
        let limit = limit.min(PARTS * chunk_len - offset);
        let last = first + (offset + limit).div_ceil(chunk_len);
        self.writable_tail(offset);
        let spare = SendSpare {
            old_capacity: self.chunks.capacity(),
            ring: self,
            pool,
        };
        spare.ring.grow_to(spare.pool, last);
        let offered = limit.min(spare.ring.chunks.len() * chunk_len - end);
        if offered == 0 {
            return None;
        }

        let count = (offset + offered).div_ceil(chunk_len);
        let filled = {
            let mut parts: [IoSliceMut<'_>; PARTS] =
                std::array::from_fn(|_| IoSliceMut::new(&mut []));
            let mut left = offered;
            for (part, chunk) in parts
                .iter_mut()
                .zip(spare.ring.chunks.range_mut(first..first + count))
            {
                let n = left.min(chunk_len - offset);
                *part = IoSliceMut::new(&mut chunk[offset..offset + n]);
                left -= n;
                offset = 0;
            }
            fill(&mut parts[..count])
        };
        Some(filled.and_then(|n| spare.commit(n, offered)))
    }

    /// Lend the pieces of a wire payload. A payload no larger than one chunk spans at most two.
    pub fn slices_into<'a, 'b>(
        &'a self,
        off: usize,
        len: usize,
        parts: &'b mut [&'a [u8]],
    ) -> &'b [&'a [u8]] {
        debug_assert!(off + len <= self.len as usize && len <= usize::from(u16::MAX));
        self.slices_at(&mut self.cursor(off), len, parts)
    }

    pub(super) fn cursor(&self, off: usize) -> SendCursor {
        let pos = usize::from(self.head) + off;
        let chunk = self.chunks.front().map_or(1, |c| c.len());
        let (index, offset) = if chunk.is_power_of_two() {
            (pos >> chunk.trailing_zeros(), pos & (chunk - 1))
        } else {
            (pos / chunk, pos % chunk)
        };
        SendCursor {
            chunk,
            index,
            offset,
        }
    }

    pub(super) fn slices_at<'a, 'b>(
        &'a self,
        cursor: &mut SendCursor,
        mut left: usize,
        parts: &'b mut [&'a [u8]],
    ) -> &'b [&'a [u8]] {
        let mut count = 0;
        while left != 0 {
            let n = left.min(cursor.chunk - cursor.offset);
            let index = cursor.index as i32;
            let chunk = if let Some(bank) = &self.loan
                && (self.start..self.loan_end()).contains(&index)
            {
                &bank.chunks[(index - self.start) as usize]
            } else {
                &self.chunks[cursor.index]
            };
            parts[count] = &chunk[cursor.offset..cursor.offset + n];
            count += 1;
            cursor.offset += n;
            if cursor.offset == cursor.chunk {
                cursor.offset = 0;
                cursor.index += 1;
            }
            left -= n;
        }
        &parts[..count]
    }

    pub fn consume(&mut self, pool: &mut Pool, n: usize) {
        debug_assert!(n <= self.len as usize);
        let head = usize::from(self.head) + n;
        self.len -= n as u32;
        if self.len == 0 {
            self.clear(pool);
            return;
        }
        let chunk = pool.chunk();
        let freed = head / chunk;
        self.head = (head % chunk) as u16;
        if freed != 0 {
            if self.loan.is_some() {
                self.start -= freed as i32;
                if self.loan_end() <= 0 {
                    self.loan = None;
                }
            }
            for part in self.chunks.drain(..freed) {
                pool.free(part);
            }
            // A nonempty remainder still owns the floor chunk.
            pool.release(freed);
        }
    }

    pub fn clear(&mut self, pool: &mut Pool) {
        self.loan = None;
        let shared = self.chunks.len().saturating_sub(1);
        for part in self.chunks.drain(..) {
            pool.free(part);
        }
        trim(&mut self.chunks);
        refund_ring::<Chunk>(
            pool,
            &mut self.index_reserved,
            self.chunks.capacity(),
            shared,
        );
        self.head = 0;
        self.len = 0;
    }

    #[cfg(feature = "fuzz-checks")]
    pub fn check_indices(&self) {
        if self.loan.is_some() {
            assert!(self.loan_end() > 0 && self.loan_end() as usize <= self.chunks.len());
            assert!((1..=MAX_PARTS).contains(&usize::from(self.loan_count)));
        }
        if self.index_reserved != 0 {
            assert!(self.chunks.capacity() <= self.index_reserved as usize);
        }
    }

    #[cfg(test)]
    pub fn chunk_count(&self) -> usize {
        self.chunks.len()
    }
}

// Keep provisional capacity inside the loan so an unwinding callback also returns it.
struct SendSpare<'a> {
    ring: &'a mut SendRing,
    pool: &'a mut Pool,
    old_capacity: usize,
}

impl SendSpare<'_> {
    fn commit(self, n: usize, offered: usize) -> io::Result<usize> {
        if n > offered {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.ring.len += n as u32;
        Ok(n)
    }
}

impl Drop for SendSpare<'_> {
    fn drop(&mut self) {
        let ring = &mut *self.ring;
        let keep = (usize::from(ring.head) + ring.len()).div_ceil(self.pool.chunk());
        if ring.chunks.len() == keep {
            return;
        }
        let shared = ring.chunks.len().saturating_sub(1) - keep.saturating_sub(1);
        while ring.chunks.len() > keep {
            let chunk = ring.chunks.pop_back().unwrap();
            self.pool.free(chunk);
        }
        let capacity = self.old_capacity.max(index_cells(keep));
        if ring.chunks.capacity() > capacity {
            ring.chunks.shrink_to(capacity);
        }
        refund_ring::<Chunk>(
            self.pool,
            &mut ring.index_reserved,
            ring.chunks.capacity(),
            shared,
        );
    }
}

/// Covers `[rd_seq, right edge)`. Chunks are allocated when data lands in them, the
/// shared-pool charge follows the advertised right edge instead (window commitment).
pub struct RecvRing {
    chunks: VecDeque<Option<Chunk>>,
    // Both are bounded by the 32-bit sequence span (intra-chunk offset
    // and whole chunks beyond the floor, respectively).
    head: u32,
    charged: u32,
    pub rd_seq: u32,
    index_reserved: u32,
}

impl RecvRing {
    pub fn new(rd_seq: u32) -> RecvRing {
        RecvRing {
            chunks: VecDeque::new(),
            head: 0,
            charged: 0,
            rd_seq,
            index_reserved: 0,
        }
    }

    fn want_charge(&self, chunk: usize, right: u32) -> usize {
        let span = self.head as usize + right.wrapping_sub(self.rd_seq) as usize;
        span.div_ceil(chunk).saturating_sub(1)
    }

    pub fn limit_right(&self, pool: &Pool, want: u32) -> u32 {
        let capacity =
            (self.charged() + 1 + pool.shared_free()) * pool.chunk() - self.head as usize;
        self.rd_seq.wrapping_add(
            want.wrapping_sub(self.rd_seq)
                .min(capacity.min(u32::MAX as usize) as u32),
        )
    }

    /// Reserve shared chunks so the window may extend to `right`.
    pub fn grow(&mut self, pool: &mut Pool, right: u32) -> bool {
        let want = self.want_charge(pool.chunk(), right);
        let extra = want.saturating_sub(self.charged());
        if !pool.reserve(extra) {
            return false;
        }
        if !fund_ring::<Option<Chunk>>(pool, &mut self.index_reserved, want + 1, 0) {
            pool.release(extra);
            return false;
        }
        self.charged += extra as u32;
        true
    }

    pub fn shrink(&mut self, pool: &mut Pool, right: u32) {
        let want = self.want_charge(pool.chunk(), right);
        if want < self.charged() {
            pool.release(self.charged() - want);
            self.charged = want as u32;
        }
        refund_ring::<Option<Chunk>>(
            pool,
            &mut self.index_reserved,
            self.chunks.capacity().max(want + 1),
            0,
        );
    }

    /// `seq` must be inside the committed window.
    pub fn write_at(&mut self, pool: &mut Pool, seq: u32, data: &[u8]) {
        let chunk_len = pool.chunk();
        let mut pos = self.head as usize + seq.wrapping_sub(self.rd_seq) as usize;
        let mut rest = data;
        while !rest.is_empty() {
            let (ci, co) = (pos / chunk_len, pos % chunk_len);
            materialize_indices(&mut self.chunks, self.index_reserved, ci + 1);
            while self.chunks.len() <= ci {
                self.chunks.push_back(None);
            }
            let chunk = self.chunks[ci].get_or_insert_with(|| pool.alloc());
            let n = (chunk_len - co).min(rest.len());
            chunk[co..co + n].copy_from_slice(&rest[..n]);
            rest = &rest[n..];
            pos += n;
        }
    }

    pub fn peek(&self, mut avail: usize) -> ([IoSlice<'_>; STREAM_PARTS], usize) {
        let mut parts = [IoSlice::new(&[]); STREAM_PARTS];
        let mut start = self.head as usize;
        let mut count = 0;
        for (part, chunk) in parts.iter_mut().zip(&self.chunks) {
            if avail == 0 {
                break;
            }
            let Some(chunk) = chunk else {
                break;
            };
            let n = avail.min(chunk.len() - start);
            *part = IoSlice::new(&chunk[start..start + n]);
            avail -= n;
            start = 0;
            count += 1;
        }
        (parts, count)
    }

    /// Copies up to `avail` in-order bytes.
    pub fn read(&mut self, pool: &mut Pool, out: &mut [u8], avail: usize) -> usize {
        self.consume_with(pool, out.len().min(avail), |done, bytes| {
            out[done..done + bytes.len()].copy_from_slice(bytes);
        })
    }

    pub fn consume(&mut self, pool: &mut Pool, n: usize) {
        let done = self.consume_with(pool, n, |_, _| {});
        debug_assert_eq!(done, n, "contiguous receive prefix must be backed");
    }

    fn consume_with(
        &mut self,
        pool: &mut Pool,
        want: usize,
        mut copy: impl FnMut(usize, &[u8]),
    ) -> usize {
        let mut done = 0;
        while done < want {
            let Some(Some(chunk)) = self.chunks.front() else {
                break;
            };
            let start = self.head as usize;
            let n = (chunk.len() - start).min(want - done);
            copy(done, &chunk[start..start + n]);
            done += n;
            self.head += n as u32;
            if self.head as usize == chunk.len() {
                if let Some(Some(c)) = self.chunks.pop_front() {
                    pool.free(c);
                }
                self.head = 0;
            }
        }
        self.rd_seq = self.rd_seq.wrapping_add(done as u32);
        done
    }

    /// The ring is empty and holds nothing out of order: give every chunk back. The progress floor
    /// stays an accounting guarantee (admission), not resident memory; the pool's small free
    /// cache keeps request/response traffic from calling the allocator on every drain.
    pub fn compact(&mut self, pool: &mut Pool, right: u32) {
        self.free_chunks(pool);
        self.shrink(pool, right);
    }

    pub fn release_all(&mut self, pool: &mut Pool) {
        self.free_chunks(pool);
        pool.release(self.charged());
        self.charged = 0;
        refund_ring::<Option<Chunk>>(pool, &mut self.index_reserved, self.chunks.capacity(), 0);
    }

    fn free_chunks(&mut self, pool: &mut Pool) {
        while let Some(c) = self.chunks.pop_front() {
            if let Some(c) = c {
                pool.free(c);
            }
        }
        trim(&mut self.chunks);
        self.head = 0;
    }

    #[cfg(feature = "fuzz-checks")]
    pub fn check_indices(&self) {
        if self.index_reserved != 0 {
            assert!(self.chunks.capacity() <= self.index_reserved as usize);
            assert!(self.charged < self.index_reserved);
        }
    }

    pub fn charged(&self) -> usize {
        self.charged as usize
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    mod send_batch;

    fn pattern(n: usize, seed: u8) -> Vec<u8> {
        (0..n)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    #[test]
    fn snapshot_does_not_inflate_the_idle_index_floor() {
        let plain = size_of::<Box<[u8]>>();
        assert_eq!(index_floor_bytes(), 4 * 2 * plain);
        assert_eq!(size_of::<Chunk>(), plain);
        assert_eq!(size_of::<Option<Chunk>>(), plain);
    }

    #[test]
    fn appending_to_the_last_pinned_chunk_releases_the_bank() {
        let chunk = MIN_CHUNK;
        let budget = MemoryBudget::new(5 * chunk);
        let mut pool = Pool::new(4).with_chunk(chunk);
        for (offset, ack) in [(0, 0), (0, 2 * chunk + 3), (chunk, 0)] {
            let mut ring = SendRing::default();
            let data = pattern(offset + ack + 100, 11);
            let mut snapshot = TcpPayload::new(&budget, chunk, data.len()).unwrap();
            assert_eq!(ring.write(&mut pool, &data), data.len());
            assert!(ring.pin(offset, data.len() - offset, &mut snapshot));
            ring.consume(&mut pool, ack);
            assert_eq!(ring.write(&mut pool, b"!"), 1);
            assert_eq!(
                snapshot.parts(&mut [&[]; MAX_PARTS]).concat(),
                data[offset..]
            );
            drop(snapshot);
            assert_eq!(budget.used(), 0, "orphaned bank after ACK of {ack} bytes");
            assert_eq!(
                ring.slices_into(0, ring.len(), &mut [&[][..]; MAX_PARTS])
                    .concat(),
                [&data[ack..], b"!"].concat()
            );
            ring.clear(&mut pool);
        }
    }

    #[test]
    fn snapshot_bank_survives_cross_chunk_ack_spare_and_retirement() {
        let chunk = MIN_CHUNK + 7;
        let budget = MemoryBudget::new(16 * chunk);
        let mut pool = Pool::new(12).with_chunk(chunk);
        let mut ring = SendRing::default();
        let mut a = TcpPayload::new(&budget, chunk, 2 * chunk).unwrap();
        let mut b = TcpPayload::new(&budget, chunk, 2 * chunk).unwrap();
        let data = pattern(3 * chunk - 3, 14);
        assert_eq!(ring.write(&mut pool, &data), data.len());
        let read = |p: &TcpPayload| p.parts(&mut [&[][..]; MAX_PARTS]).concat();
        assert!(ring.pin(chunk - 4, 2 * chunk, &mut a));
        ring.consume(&mut pool, chunk + 3);
        let wrote = ring
            .with_spare::<2>(&mut pool, chunk, |parts| {
                parts[0].fill(82);
                Ok(3)
            })
            .unwrap()
            .unwrap();
        assert_eq!(wrote, 3);
        let mut remaining = data[chunk + 3..].to_vec();
        remaining.extend([82; 3]);
        assert_eq!(
            ring.slices_into(0, ring.len(), &mut [&[][..]; MAX_PARTS])
                .concat(),
            remaining
        );
        assert!(ring.pin(0, ring.len(), &mut b));
        ring.unpin(&mut a);
        ring.clear(&mut pool);
        drop((pool, ring));
        assert_eq!(read(&a), data[chunk - 4..3 * chunk - 4]);
        assert_eq!(read(&b), remaining);
        assert!(budget.used() >= 6 * chunk);
        drop((a, b));
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn send_ring_roundtrip_across_chunks() {
        let mut pool = Pool::new(8);
        let mut ring = SendRing::default();
        let data = pattern(CHUNK * 2 + 100, 1);
        assert_eq!(ring.write(&mut pool, &data), data.len());
        assert_eq!(ring.chunk_count(), 3);
        assert_eq!(pool.shared_used(), 2, "first chunk is the free floor");
        let mut parts = [&[][..]; 2];
        let [a, b] = ring.slices_into(CHUNK - 10, 30, &mut parts) else {
            panic!("unaligned payload spans two chunks")
        };
        assert_eq!((a.len(), b.len()), (10, 20));
        assert_eq!([*a, *b].concat(), data[CHUNK - 10..CHUNK + 20]);
        ring.consume(&mut pool, CHUNK + 5);
        assert_eq!(ring.len(), data.len() - CHUNK - 5);
        assert_eq!(pool.shared_used(), 1);
        let mut parts = [&[][..]; 2];
        assert_eq!(
            ring.slices_into(0, 50, &mut parts),
            &[&data[CHUNK + 5..CHUNK + 55]]
        );
        ring.consume(&mut pool, ring.len());
        assert_eq!(
            (pool.shared_used(), pool.live_chunks(), ring.chunk_count()),
            (0, 0, 0),
            "a fully acknowledged ring holds no chunk"
        );
    }

    #[test]
    fn send_ring_keeps_its_floor_accounting_across_a_drain() {
        let mut pool = Pool::new(2);
        let mut ring = SendRing::default();
        let data = pattern(CHUNK * 3, 5);
        for _ in 0..2 {
            assert_eq!(ring.write(&mut pool, &data), data.len());
            assert_eq!(pool.shared_used(), 2, "first chunk is the free floor");
            ring.consume(&mut pool, data.len());
            assert_eq!((pool.shared_used(), pool.live_chunks()), (0, 0));
        }
        assert_eq!(ring.tail_room(&pool), CHUNK);
    }

    #[test]
    fn send_ring_stops_when_shared_pool_is_empty() {
        let mut pool = Pool::new(1);
        let mut ring = SendRing::default();
        let data = pattern(CHUNK * 4, 2);
        assert_eq!(ring.write(&mut pool, &data), 2 * CHUNK);
        assert_eq!(ring.write(&mut pool, &data), 0);
    }

    #[test]
    fn recv_ring_ooo_write_then_inorder_read() {
        let mut pool = Pool::new(8);
        let mut ring = RecvRing::new(1000);
        let right = 1000 + 3 * CHUNK as u32;
        assert!(ring.grow(&mut pool, right));
        assert_eq!(ring.charged(), 2);
        let tail = pattern(100, 9);
        ring.write_at(&mut pool, 1000 + CHUNK as u32 + 50, &tail);
        assert_eq!(pool.live_chunks(), 1, "only the touched chunk is allocated");
        let head = pattern(CHUNK + 50, 3);
        ring.write_at(&mut pool, 1000, &head);
        let mut out = vec![0u8; CHUNK + 150];
        assert_eq!(ring.read(&mut pool, &mut out, CHUNK + 150), CHUNK + 150);
        assert_eq!(&out[..CHUNK + 50], &head[..]);
        assert_eq!(&out[CHUNK + 50..], &tail[..]);
        assert_eq!(ring.rd_seq, 1000 + CHUNK as u32 + 150);
        ring.shrink(&mut pool, right);
        assert_eq!(ring.charged(), 1);
    }

    #[test]
    fn recv_ring_compact_releases_every_chunk_and_keeps_the_charge_floor() {
        let mut pool = Pool::new(8);
        let mut ring = RecvRing::new(5);
        let right = 5 + 2 * CHUNK as u32;
        assert!(ring.grow(&mut pool, right));
        ring.write_at(&mut pool, 5, &pattern(10, 4));
        let mut out = [0u8; 10];
        assert_eq!(ring.read(&mut pool, &mut out, 10), 10);
        ring.compact(&mut pool, right + 10);
        assert_eq!(pool.live_chunks(), 0, "a drained ring holds no chunk");
        assert_eq!(ring.charged(), 1, "the window stays committed");
        ring.write_at(&mut pool, 15, &pattern(10, 5));
        assert_eq!(
            pool.live_chunks(),
            1,
            "the next segment allocates lazily again"
        );
        ring.release_all(&mut pool);
        assert_eq!((pool.live_chunks(), pool.shared_used()), (0, 0));
    }

    #[test]
    fn receive_floor_commits_all_sixteen_kib_without_shared_memory() {
        let mut pool = Pool::new(0);
        let mut ring = RecvRing::new(1000);
        let right = ring.limit_right(&pool, 1000 + u16::MAX as u32);
        assert_eq!(right, 1000 + CHUNK as u32);
        assert!(ring.grow(&mut pool, right));
        assert_eq!(pool.shared_used(), 0);
    }

    #[test]
    fn metadata_reclaims_cached_chunks_before_exceeding_truesize_budget() {
        let mut pool = Pool::with_limits(CHUNK, 3 * CHUNK);
        let a = pool.alloc();
        let b = pool.alloc();
        let c = pool.alloc();
        pool.free(c);
        assert_eq!(pool.allocated_bytes(), 3 * CHUNK);
        pool.metadata_grow(64);
        assert_eq!(pool.allocated_bytes(), 2 * CHUNK + 64);
        pool.free(a);
        pool.free(b);
        pool.metadata_shrink(64);
        assert_eq!(
            pool.allocated_bytes(),
            CHUNK,
            "an idle pool caches one chunk"
        );
    }

    #[test]
    fn free_cache_follows_the_chunks_in_use() {
        let mut pool = Pool::new(0);
        let chunks: Vec<Chunk> = (0..200).map(|_| pool.alloc()).collect();
        for c in chunks {
            pool.free(c);
        }
        assert_eq!(pool.live_chunks(), 0);
        assert_eq!(
            pool.allocated_bytes(),
            CHUNK,
            "drained pool keeps one spare"
        );
        let mut held: Vec<Chunk> = (0..300).map(|_| pool.alloc()).collect();
        let last = held.pop().unwrap();
        for c in held {
            pool.free(c);
        }
        assert_eq!(
            pool.allocated_bytes(),
            257 * CHUNK,
            "bursts refill from the cache while a chunk is in use"
        );
        pool.free(last);
        assert_eq!(pool.allocated_bytes(), CHUNK);
        // A refill after a drain is served from the cache, not the allocator.
        let c = pool.alloc();
        assert_eq!(pool.allocated_bytes(), CHUNK);
        pool.free(c);
    }

    #[test]
    fn transparent_free_cache_is_byte_bounded_even_with_large_chunks() {
        let now = Instant::now();
        for chunk in [TRANSPARENT_CHUNK, CHUNK, 17000, MAX_CHUNK] {
            let limit = 2 << 20;
            let mut pool = Pool::with_limits(limit, limit)
                .with_chunk(chunk)
                .with_cache(true, now);
            let chunks: Vec<_> = (0..limit / chunk).map(|_| pool.alloc()).collect();
            for c in chunks {
                pool.free(c);
            }
            let bound = Pool::overhead_bound(limit, chunk, true).unwrap();
            assert_eq!(pool.free.len(), (1 << 20) / chunk);
            assert!(pool.free.capacity() * size_of::<Chunk>() + pool.allocated_bytes() <= bound);
            assert_eq!(
                bound,
                pool.allocated_bytes() + 3 * FREE_CACHE * size_of::<Chunk>()
            );
            pool.metadata_grow(limit - chunk);
            assert_eq!(pool.allocated_bytes(), limit);
            assert_eq!(pool.free.len(), 1);
            assert!(pool.idle_deadline().is_none());
        }
    }

    #[test]
    fn accounted_pool_funds_free_cache_storage() {
        let cache_peak = 3 * FREE_CACHE * size_of::<Chunk>();
        let bound = |limit| Pool::overhead_bound(limit, TRANSPARENT_CHUNK, true);
        for limit in [8 << 20, 48 << 20] {
            assert_eq!(bound(limit), Some((1 << 20) + cache_peak));
        }
        assert_eq!(bound(512 << 10), Some((512 << 10) + cache_peak));
        assert_eq!(bound(10 << 10), Some((8 << 10) + cache_peak));
        assert_eq!(bound(usize::MAX), None);
        assert_eq!(Pool::overhead_bound(0, 0, true), None);
    }

    #[test]
    fn failed_tx_index_credit_rolls_back_the_tentative_payload_charge() {
        let budget = MemoryBudget::new(4 * CHUNK);
        let mut pool = Pool::with_limits(16 * CHUNK, 32 * CHUNK)
            .with_budget(Some(budget.clone()))
            .with_index_accounting();
        let mut ring = SendRing::default();
        assert_eq!(ring.write(&mut pool, &[1; 4 * CHUNK]), 4 * CHUNK);
        assert_eq!(budget.used(), 3 * CHUNK);
        assert_eq!(ring.write(&mut pool, &[2]), 0);
        assert_eq!(ring.len(), 4 * CHUNK);
        assert_eq!(budget.used(), 3 * CHUNK);
        ring.clear(&mut pool);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn partially_drained_tx_keeps_its_actual_index_high_water_funded() {
        let budget = MemoryBudget::new(32 * CHUNK);
        let mut pool = Pool::with_limits(16 * CHUNK, 32 * CHUNK)
            .with_budget(Some(budget.clone()))
            .with_index_accounting();
        let mut ring = SendRing::default();
        assert_eq!(ring.write(&mut pool, &[1; 9 * CHUNK]), 9 * CHUNK);
        let indices = (16 - KEEP_SLOTS) * std::mem::size_of::<Chunk>();
        assert_eq!(budget.used(), 8 * CHUNK + indices);
        ring.consume(&mut pool, 8 * CHUNK);
        assert_eq!(ring.chunks.capacity(), 16);
        assert_eq!(budget.used(), indices);
        let held = budget.reserve(budget.limit() - budget.used()).unwrap();
        assert_eq!(ring.write(&mut pool, &[2]), 0);
        drop(held);
        ring.clear(&mut pool);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn lazy_rx_backing_and_remaining_promises_keep_their_index_credit() {
        let budget = MemoryBudget::new(32 * CHUNK);
        let mut pool = Pool::with_limits(16 * CHUNK, 32 * CHUNK)
            .with_budget(Some(budget.clone()))
            .with_index_accounting();
        let mut ring = RecvRing::new(1000);
        let right = 1000 + 9 * CHUNK as u32;
        assert!(ring.grow(&mut pool, right));
        let indices = (16 - KEEP_SLOTS) * std::mem::size_of::<Option<Chunk>>();
        assert_eq!(budget.used(), 8 * CHUNK + indices);
        assert_eq!(
            ring.chunks.capacity(),
            0,
            "window funding is not eager allocation"
        );
        let held = budget.reserve(budget.limit() - budget.used()).unwrap();
        ring.write_at(&mut pool, 1000, &[3; 9 * CHUNK]);
        let mut read = [0; 8 * CHUNK];
        assert_eq!(ring.read(&mut pool, &mut read, 8 * CHUNK), 8 * CHUNK);
        ring.shrink(&mut pool, right);
        assert_eq!(budget.used(), held.bytes() + indices);
        assert_eq!(ring.chunks.capacity(), 16);
        drop(held);
        ring.release_all(&mut pool);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn receive_index_failure_refunds_optional_payload_growth_and_keeps_the_floor() {
        let budget = MemoryBudget::new(8 * CHUNK);
        let mut pool = Pool::with_limits(16 * CHUNK, 32 * CHUNK)
            .with_budget(Some(budget.clone()))
            .with_index_accounting();
        let mut ring = RecvRing::new(1000);
        assert!(ring.grow(&mut pool, 1000 + CHUNK as u32));
        assert!(!ring.grow(&mut pool, 1000 + 9 * CHUNK as u32));
        assert_eq!(budget.used(), 0);
        assert_eq!(ring.charged(), 0);
        let held = budget.reserve(budget.limit()).unwrap();
        ring.write_at(&mut pool, 1000, &[1; CHUNK]);
        let mut read = [0; CHUNK];
        assert_eq!(ring.read(&mut pool, &mut read, CHUNK), CHUNK);
        ring.release_all(&mut pool);
        assert_eq!(budget.used(), held.bytes());
        drop(held);
    }
}
