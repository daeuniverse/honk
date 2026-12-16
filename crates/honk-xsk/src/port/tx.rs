use super::*;
mod burst;
pub use burst::GeneratedTx;

pub(super) fn class_index(class: TxClass) -> usize {
    match class {
        TxClass::Control => 0,
        TxClass::Bulk => 1,
    }
}

/// Unpadded L2 extent and the L3 producer's checksum contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TxFrame {
    pub len: usize,
    pub l2_len: usize,
    pub csum: honk_netstack::TxCsum,
}

impl TxFrame {
    pub fn full(len: usize) -> Self {
        Self {
            len,
            l2_len: 0,
            csum: honk_netstack::TxCsum::Full,
        }
    }

    fn checksum(self, reg: TxRegistration, segments: usize) -> io::Result<Option<(u16, u16)>> {
        let honk_netstack::TxCsum::Partial { start, offset } = self.csum else {
            return Ok(None);
        };
        if reg != TxRegistration::Registered
            || segments != 1
            || !matches!(self.l2_len, 14 | 18 | 22)
        {
            return Err(invalid_config(
                "partial checksum requires a registered single-frame TX",
            ));
        }
        let start = u16::try_from(self.l2_len)
            .ok()
            .and_then(|l2| l2.checked_add(start))
            .filter(|s| usize::from(*s) + usize::from(offset) + 2 <= self.len)
            .ok_or_else(|| invalid_config("TX checksum field outside packet"))?;
        Ok(Some((start, offset)))
    }
}

const NO_TX_OWNER: u32 = u32::MAX;
const _: () = assert!(MAX_SEGMENTS <= u8::MAX as usize);

// Keep the tag and count together in front of the aligned owner.
#[repr(u8)]
pub(super) enum TxOwnerSlot<L> {
    Free(u32),
    Occupied { remaining: u8, retained: L },
}

pub(super) struct Sidecar<L> {
    pub(super) slots: Box<[TxOwnerSlot<L>]>,
    free: u32,
    pub(super) reservation: Option<MemoryReservation>,
}

impl<L> Sidecar<L> {
    pub(super) fn new(config: PortConfig, budget: &Arc<MemoryBudget>) -> io::Result<Self> {
        let count = config.control_frames + config.bulk_frames;
        if count == 0 {
            return Ok(Self {
                slots: Box::new([]),
                free: NO_TX_OWNER,
                reservation: None,
            });
        }
        let reservation = reserve(budget, Self::bytes(config)?)?;
        let slots = (1..count as u32)
            .chain([NO_TX_OWNER])
            .map(TxOwnerSlot::Free)
            .collect();
        Ok(Self {
            slots,
            free: 0,
            reservation: Some(reservation),
        })
    }

    pub(super) fn bytes(config: PortConfig) -> io::Result<usize> {
        Layout::array::<TxOwnerSlot<L>>(config.control_frames + config.bulk_frames)
            .map(|layout| layout.size())
            .map_err(|_| invalid_config("TX sidecar extent overflow"))
    }

    pub(super) fn occupy(&mut self, retained: L, remaining: u8) -> u32 {
        let index = self.reserve_slot().expect("available TX sidecar");
        self.slots[index as usize] = TxOwnerSlot::Occupied {
            remaining,
            retained,
        };
        index
    }

    fn reserve_slot(&mut self) -> Option<u32> {
        let index = self.free;
        let slot = self.slots.get(index as usize)?;
        let TxOwnerSlot::Free(next) = slot else {
            unreachable!("TX sidecar free list points to an occupied slot");
        };
        self.free = *next;
        Some(index)
    }

    pub(super) fn release(&mut self, index: u32) {
        let next = self.free;
        self.free = index;
        self.slots[index as usize] = TxOwnerSlot::Free(next);
    }

    #[cfg(test)]
    pub(super) fn occupied(&self) -> impl Iterator<Item = (&L, u8)> {
        self.slots.iter().filter_map(|slot| match slot {
            TxOwnerSlot::Free(_) => None,
            TxOwnerSlot::Occupied {
                remaining,
                retained,
            } => Some((retained, *remaining)),
        })
    }
}

impl<L> Drop for Sidecar<L> {
    fn drop(&mut self) {
        if self
            .slots
            .iter()
            .any(|slot| matches!(slot, TxOwnerSlot::Occupied { .. }))
        {
            // No CQ or device-release fence: dropping retained values would falsely dispose
            // core outputs. Keep their separately funded storage through process exit too.
            std::mem::forget(std::mem::replace(&mut self.slots, Box::new([])));
            std::mem::forget(self.reservation.take());
        }
    }
}

struct CompletedOwners<'a, L> {
    sidecar: &'a mut Sidecar<L>,
    indices: &'a [u32],
}

impl<L> Drop for CompletedOwners<'_, L> {
    fn drop(&mut self) {
        // Keep each slot reachable if an owner's destructor unwinds mid-prefix.
        let mut next = self.sidecar.free;
        for &index in self.indices {
            self.sidecar.release(index);
        }
        for &index in self.indices.iter().rev() {
            let TxOwnerSlot::Free(link) = &mut self.sidecar.slots[index as usize] else {
                unreachable!()
            };
            *link = next;
            next = index;
        }
        self.sidecar.free = next;
    }
}

pub(super) struct PreparedTx {
    pub(super) lease: FrameLease,
    pub(super) length: u32,
    options: u32,
    class: TxClass,
}

pub(super) struct TxReservation<'a, L> {
    pub(super) port: &'a mut Port<L>,
    pub(super) prepared: Option<PreparedTx>,
}

impl<L> TxReservation<'_, L> {
    pub(super) fn publish(mut self, retained: L) -> io::Result<()> {
        // Publication owns fatal retention from submission onward, including a failed kick.
        let prepared = self.prepared.take().expect("unpublished TX reservation");
        self.port.publish_tx(prepared, retained)
    }
}

impl<L> Drop for TxReservation<'_, L> {
    fn drop(&mut self) {
        if let Some(prepared) = self.prepared.take()
            && let Err(error) = self.port.cancel_tx_lease(prepared.lease)
        {
            increment(&mut self.port.counters.invalid);
            self.port.close();
            tracing::error!(%error, "failed to cancel unpublished XDP TX");
        }
    }
}

struct TxBatchGuard<'a, L> {
    port: &'a mut Port<L>,
}

impl<L> Drop for TxBatchGuard<'_, L> {
    fn drop(&mut self) {
        if self.port.tx_batch_active {
            self.port.publish_tx_prefix();
            self.port.tx_batch_active = false;
            self.port.close();
        }
    }
}

impl<L> Port<L> {
    #[inline]
    fn cancel_tx_lease(&mut self, lease: FrameLease) -> io::Result<()> {
        self.ledger
            .cancel_tx(lease)
            .map_err(|e| self.ledger_error("cancel_tx", Some(lease.address()), e))
    }

    #[inline]
    fn submit_tx_lease(&mut self, lease: FrameLease, length: usize, owner: u32) -> io::Result<u64> {
        self.ledger
            .submit_tx(lease, length, owner)
            .map_err(|e| self.ledger_error("submit_tx", Some(lease.address()), e))
    }

    /// Publish complete TX chains at the batch boundary or an intervening observation.
    /// Work and final wakeup results are independent, including after work fails.
    /// Panicking work closes admission without I/O or releasing published owners.
    /// Scopes on the same Port must not nest or span an asynchronous suspension.
    pub fn transmit_batch<R>(&mut self, work: impl FnOnce(&mut Self) -> R) -> (R, io::Result<()>) {
        let (value, kick, _) = self.transmit_batch_with(TxBatchWake::Immediate, work);
        (value, kick)
    }

    /// A deferred wake belongs to this live Port until a Settle batch or explicit settlement.
    pub fn transmit_batch_with<R>(
        &mut self,
        wake: TxBatchWake,
        work: impl FnOnce(&mut Self) -> R,
    ) -> (R, io::Result<()>, bool) {
        self.batch_exit(wake, KickSite::TxBatch, work)
    }

    /// Output following this port's receive batch in the same turn. Recheck a late
    /// FILL request only if the receive pass did not already attempt a wakeup.
    pub fn transmit_after_rx<R>(
        &mut self,
        wake: TxBatchWake,
        work: impl FnOnce(&mut Self) -> R,
    ) -> (R, io::Result<()>, bool) {
        self.batch_exit(wake, KickSite::TxAfterRx, work)
    }

    /// Same TX publication and wake policy for a batch enclosing RX callbacks.
    pub fn receive_tx_batch<R>(
        &mut self,
        wake: TxBatchWake,
        work: impl FnOnce(&mut Self) -> R,
    ) -> (R, io::Result<()>, bool) {
        self.batch_exit(wake, KickSite::RxBatch, work)
    }

    fn batch_exit<R>(
        &mut self,
        wake: TxBatchWake,
        site: KickSite,
        work: impl FnOnce(&mut Self) -> R,
    ) -> (R, io::Result<()>, bool) {
        assert!(!self.tx_batch_active, "nested Port transmit scope");
        let before = self.counters.submitted;
        if let Some(tx) = &self.rings.tx {
            self.tx_cached_consumer.set(tx.consumer());
        }
        self.tx_batch_active = true;
        let guard = TxBatchGuard { port: self };
        let result = work(guard.port);
        guard.port.publish_tx_prefix();
        let active = wake == TxBatchWake::Immediate || !guard.port.closed.get();
        let rx = if active {
            guard.port.kick_rx(site)
        } else {
            Ok(())
        };
        let outstanding = guard.port.counters.submitted != guard.port.counters.completed;
        let deferred = wake == TxBatchWake::DeferUnchanged
            && !guard.port.closed.get()
            && outstanding
            && guard.port.counters.submitted == before;
        let tx = if outstanding
            && !deferred
            && (wake == TxBatchWake::Immediate || !guard.port.closed.get())
        {
            guard.port.kick_tx(site)
        } else {
            Ok(())
        };
        guard.port.tx_batch_active = false;
        (result, rx.and(tx), deferred)
    }

    pub fn settle_deferred_tx(&mut self) -> io::Result<()> {
        if self.closed.get() {
            return Ok(());
        }
        self.kick_outstanding_tx()
    }

    /// Copy borrowed L2 segments directly to reserved UMEM chunks, then publish once.
    pub fn transmit_segments(
        &mut self,
        class: TxClass,
        segments: &[&[u8]],
        retained: L,
    ) -> io::Result<()> {
        self.require_tx()?;
        let length = segments
            .iter()
            .try_fold(0usize, |sum, part| sum.checked_add(part.len()))
            .ok_or_else(|| invalid_config("invalid TX packet extent"))?;
        self.transmit_with(class, TxFrame::full(length), retained, |_, output| {
            let mut part = 0;
            let mut offset = 0;
            for chunk in output {
                let mut written = 0;
                while written < chunk.len() {
                    if offset == segments[part].len() {
                        part += 1;
                        offset = 0;
                        continue;
                    }
                    let bytes = (chunk.len() - written).min(segments[part].len() - offset);
                    chunk[written..written + bytes]
                        .copy_from_slice(&segments[part][offset..offset + bytes]);
                    written += bytes;
                    offset += bytes;
                }
            }
            Ok(())
        })
    }

    /// Reserve every frame/descriptor before materialization; writer failure publishes nothing.
    pub fn transmit_with(
        &mut self,
        class: TxClass,
        frame: TxFrame,
        retained: L,
        writer: impl FnOnce(&L, &mut [&mut [u8]]) -> io::Result<()>,
    ) -> io::Result<()> {
        self.require_tx()?;
        let length = frame.len;
        let (wire_length, count) = self.tx_packet_layout(length)?;
        let checksum = frame.checksum(self.tx_registration, count)?;
        let prefix = self.tx_registration.metadata_len();
        let capacity = FRAME_SIZE - prefix;
        let used = self.tx_used(count).map_err(|error| self.invalid(error))?;
        if !self.tx_chain_credit(class, count, used) {
            increment(&mut self.tx_counts[class_index(class)].port_would_block);
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "whole TX chain unavailable",
            ));
        }
        if self.sidecar.free == NO_TX_OWNER {
            return Err(io::Error::other("no TX sidecar"));
        }
        let mut leases = [None; MAX_SEGMENTS];
        for index in 0..count {
            match self.ledger.reserve_tx(class) {
                Ok(lease) => leases[index] = Some(lease),
                Err(error) => {
                    let error = self.ledger_error("reserve_tx", None, error);
                    for lease in leases[..index].iter_mut() {
                        self.cancel_tx_lease(lease.take().expect("reserved chain"))?;
                    }
                    return Err(error);
                }
            }
        }
        let materialized = (|| {
            let mut chunks: [&mut [u8]; MAX_SEGMENTS] =
                std::array::from_fn(|_| &mut [] as &mut [u8]);
            for index in 0..count {
                let bytes = (wire_length - index * capacity).min(capacity);
                let address = leases[index].expect("reserved chain").address();
                if prefix != 0 {
                    self.umem.write_tx_prefix(address, checksum)?;
                }
                let pointer = self.umem.frame_pointer(address + prefix as u64, bytes)?;
                // SAFETY: distinct reserved ledger leases identify nonoverlapping TX chunks;
                // no descriptor is published and RX occupies a disjoint UMEM partition.
                let chunk = unsafe { std::slice::from_raw_parts_mut(pointer, bytes) };
                let packet_bytes = (length - index * capacity).min(bytes);
                chunk[packet_bytes..].fill(0);
                chunks[index] = &mut chunk[..packet_bytes];
            }
            writer(&retained, &mut chunks[..count])
        })();
        if let Err(error) = materialized {
            for lease in leases[..count].iter_mut().filter_map(Option::take) {
                self.cancel_tx_lease(lease)?;
            }
            return Err(error);
        }
        let owner = self.sidecar.occupy(retained, count as u8);
        for (index, lease) in leases[..count].iter_mut().enumerate() {
            let bytes = (wire_length - index * capacity).min(capacity);
            let address = self
                .submit_tx_lease(lease.take().expect("reserved chain"), bytes, owner)
                .map_err(|error| self.invalid(error))?;
            self.rings.tx.as_mut().expect("reserved TX chain").write(
                self.tx_producer.wrapping_add(index as u32),
                Descriptor {
                    addr: address + prefix as u64,
                    len: bytes as u32,
                    options: u32::from(index + 1 < count) | (u32::from(checksum.is_some()) << 1),
                },
            );
        }
        self.commit_tx_packet(class, count)
    }

    /// Generate one complete L2 packet directly in an unpublished UMEM frame.
    /// Resource shortage returns WouldBlock without calling `generate`; None publishes nothing.
    /// Only the returned actual extent (with minimum Ethernet padding) is submitted.
    /// The callback receives exactly `max_length` bytes and must return 14..=max_length.
    /// None, errors and panics cancel unpublished storage, without I/O.
    /// A kick error after publication still retains the submitted packet and its owner.
    pub fn transmit_generated(
        &mut self,
        class: TxClass,
        max_length: usize,
        generate: impl FnOnce(&mut [u8]) -> io::Result<Option<(TxFrame, L)>>,
    ) -> io::Result<bool> {
        self.require_tx()?;
        let (padded_max, count) = self.tx_packet_layout(max_length)?;
        if count != 1 {
            return Err(invalid_config("generated TX must fit one UMEM frame"));
        }
        let prepared = self.reserve_single_tx(class)?;
        let address = prepared.lease.address();
        let prefix = self.tx_registration.metadata_len();
        let mut reservation = TxReservation {
            port: self,
            prepared: Some(prepared),
        };
        let pointer = reservation
            .port
            .umem
            .frame_pointer(address + prefix as u64, padded_max)
            .map_err(|error| reservation.port.invalid(error))?;
        // SAFETY: this checked extent belongs to the sole unpublished TX reservation,
        // disjoint from RX and outstanding TX. The borrow ends before submission.
        let frame = unsafe { std::slice::from_raw_parts_mut(pointer, padded_max) };
        let Some((packet, retained)) = generate(&mut frame[..max_length])? else {
            return Ok(false);
        };
        let actual_length = packet.len;
        if !(14..=max_length).contains(&actual_length) {
            return Err(invalid_config("invalid generated TX packet extent"));
        }
        let (wire_length, _) = reservation.port.tx_packet_layout(actual_length)?;
        frame[actual_length..wire_length].fill(0);
        let checksum = packet.checksum(reservation.port.tx_registration, 1)?;
        if prefix != 0 {
            reservation.port.umem.write_tx_prefix(address, checksum)?;
        }
        let prepared = reservation.prepared.as_mut().expect("reserved TX");
        prepared.length = wire_length as u32;
        prepared.options = u32::from(checksum.is_some()) << 1;
        reservation.publish(retained)?;
        Ok(true)
    }

    pub fn tx_credit(&self, class: TxClass) -> bool {
        self.tx_packet_credit(class, 60)
    }

    /// Check the entire packet before taking its output owner; one task owns every mutation.
    pub fn tx_packet_credit(&self, class: TxClass, length: usize) -> bool {
        if !self.config.tx_enabled() {
            return false;
        }
        let Ok((_, count)) = self.tx_packet_layout(length) else {
            return false;
        };
        self.tx_used(count)
            .is_ok_and(|used| self.tx_chain_credit(class, count, used))
    }

    /// Conservative packet count for this port's largest admitted Ethernet frame.
    /// A zero count can still leave credit for one shorter packet.
    pub fn tx_packet_capacity(&mut self, class: TxClass) -> io::Result<usize> {
        if !self.config.tx_enabled() {
            return Ok(0);
        }
        let (_, count) = self.tx_packet_layout(self.mtu as usize + 22)?;
        let used = self.tx_used(count).map_err(|error| self.invalid(error))?;
        Ok(if self.closed.get() {
            0
        } else {
            self.tx_free[class_index(class)].min(self.config.ring_size as usize - used as usize)
                / count
        })
    }

    fn tx_used(&self, count: usize) -> io::Result<u32> {
        let size = self.config.ring_size;
        if self.tx_batch_active {
            let used = ring::distance(self.tx_producer, self.tx_cached_consumer.get(), size)?;
            if count <= (size - used) as usize {
                return Ok(used);
            }
        }
        let consumer = self.rings.tx.as_ref().expect("TX credit").consumer();
        if self.tx_batch_active {
            self.tx_cached_consumer.set(consumer);
        }
        ring::distance(self.tx_producer, consumer, size)
    }

    /// Generate a bounded prefix within an active TX batch and publish its producer before
    /// returning, including on a later generator error. The outer batch still owns the kick.
    pub fn transmit_published_burst<R>(
        &mut self,
        class: TxClass,
        max_length: usize,
        limit: usize,
        generate: impl FnOnce(&mut [&mut [u8]], &mut GeneratedTx<'_, L>) -> io::Result<R>,
    ) -> io::Result<R> {
        self.require_tx()?;
        assert!(self.tx_batch_active, "publication before batch kick");
        let work = self.transmit_generated_burst(class, max_length, limit, generate);
        self.publish_tx_prefix();
        work
    }

    pub(super) fn publish_tx_prefix(&self) {
        if self.tx_unpublished.get() {
            self.rings
                .tx
                .as_ref()
                .expect("unpublished TX")
                .publish_producer(self.tx_producer);
            self.tx_unpublished.set(false);
        }
    }

    fn commit_tx_packet(&mut self, class: TxClass, count: usize) -> io::Result<()> {
        self.tx_free[class_index(class)] -= count;
        self.tx_producer = self.tx_producer.wrapping_add(count as u32);
        self.counters.submitted = self.counters.submitted.saturating_add(count as u64);
        increment(&mut self.tx_counts[class_index(class)].published);
        self.counters.published();
        if self.tx_batch_active {
            self.tx_unpublished.set(true);
            Ok(())
        } else {
            self.rings
                .tx
                .as_ref()
                .expect("committed TX")
                .publish_producer(self.tx_producer);
            self.kick_tx(KickSite::Standalone)
        }
    }

    fn require_tx(&self) -> io::Result<()> {
        if self.config.tx_enabled() {
            Ok(())
        } else {
            Err(rx_only_tx())
        }
    }

    fn tx_packet_layout(&self, length: usize) -> io::Result<(usize, usize)> {
        if length < 14 || length > self.mtu as usize + 22 {
            return Err(invalid_config("invalid TX packet extent"));
        }
        let wire_length = length.max(60);
        let count = wire_length.div_ceil(FRAME_SIZE - self.tx_registration.metadata_len());
        if count > MAX_SEGMENTS || (count > 1 && !self.scatter_gather) {
            return Err(invalid_config("TX requires negotiated scatter/gather"));
        }
        Ok((wire_length, count))
    }

    fn tx_chain_credit(&self, class: TxClass, count: usize, used: u32) -> bool {
        !self.closed.get()
            && self.tx_free[class_index(class)] >= count
            && self.config.ring_size as usize - used as usize >= count
    }

    pub(super) fn reserve_single_tx(&mut self, class: TxClass) -> io::Result<PreparedTx> {
        self.require_tx()?;
        let used = self.tx_used(1).map_err(|error| self.invalid(error))?;
        let blocked = || io::Error::new(io::ErrorKind::WouldBlock, "single TX frame unavailable");
        if !self.tx_chain_credit(class, 1, used) || self.sidecar.free == NO_TX_OWNER {
            increment(&mut self.tx_counts[class_index(class)].port_would_block);
            return Err(blocked());
        }
        let lease = match self.ledger.reserve_tx(class) {
            Ok(lease) => lease,
            Err(error @ (LedgerError::NoFrame | LedgerError::NoDescriptor)) => {
                increment(&mut self.tx_counts[class_index(class)].port_would_block);
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    self.ledger_error("reserve_tx", None, error),
                ));
            }
            Err(error) => return Err(self.invalid(self.ledger_error("reserve_tx", None, error))),
        };
        Ok(PreparedTx {
            lease,
            length: 0,
            options: 0,
            class,
        })
    }

    fn prepare_tx(
        &mut self,
        class: TxClass,
        header: &[u8; 14],
        l3: &[u8],
    ) -> io::Result<PreparedTx> {
        if header.len().checked_add(l3.len()).is_none_or(|n| n > 1514) {
            return Err(invalid_config("TX frame exceeds Ethernet MTU 1500"));
        }
        let prepared = self.reserve_single_tx(class)?;
        let address = prepared.lease.address();
        let prefix = self.tx_registration.metadata_len();
        let mut reservation = TxReservation {
            port: self,
            prepared: Some(prepared),
        };
        if prefix != 0 {
            reservation.port.umem.write_tx_prefix(address, None)?;
        }
        let length = reservation
            .port
            .umem
            .write_frame(address, prefix, header, l3)
            .map_err(|error| reservation.port.invalid(error))?;
        reservation.prepared.as_mut().expect("reserved TX").length = length;
        Ok(reservation.prepared.take().expect("prepared TX"))
    }

    fn publish_tx(&mut self, prepared: PreparedTx, retained: L) -> io::Result<()> {
        let owner = self.sidecar.occupy(retained, 1);
        let address = self
            .submit_tx_lease(prepared.lease, prepared.length as usize, owner)
            .map_err(|error| self.invalid(error))?;
        self.rings.tx.as_mut().expect("reserved TX frame").write(
            self.tx_producer,
            Descriptor {
                addr: address + self.tx_registration.metadata_len() as u64,
                len: prepared.length,
                options: prepared.options,
            },
        );
        self.commit_tx_packet(prepared.class, 1)
    }

    pub fn transmit(
        &mut self,
        class: TxClass,
        header: &[u8; 14],
        l3: &[u8],
        retained: L,
    ) -> io::Result<()> {
        self.require_tx()?;
        let prepared = self.prepare_tx(class, header, l3)?;
        self.publish_tx(prepared, retained)
    }

    /// Borrow the packet before moving its owner into the same preallocated TX sidecar.
    pub fn transmit_retained(
        &mut self,
        class: TxClass,
        header: &[u8; 14],
        retained: L,
    ) -> io::Result<()>
    where
        L: AsRef<[u8]>,
    {
        self.require_tx()?;
        let prepared = self.prepare_tx(class, header, retained.as_ref())?;
        self.publish_tx(prepared, retained)
    }

    /// Lend only owners whose final descriptor returned; sidecars are dropped afterward.
    /// A later invalid CQ still commits and releases the validated prefix.
    pub fn complete(&mut self, release: impl FnOnce(&mut [Option<&mut L>])) -> io::Result<usize> {
        if !self.config.tx_enabled() {
            return Ok(0);
        }
        self.publish_tx_prefix();
        ring::distance(
            self.tx_producer,
            self.rings.tx.as_ref().expect("TX completion").consumer(),
            self.config.ring_size,
        )
        .map_err(|error| self.invalid(error))?;
        let producer = self.rings.cq.producer();
        let count = ring::distance(producer, self.cq_consumer, self.config.ring_size)
            .map_err(|error| self.invalid(error))?
            .min(64);
        let mut indices = [0; 64];
        let mut owners = 0;
        let mut sorted = true;
        let mut completed = 0;
        let mut failure = None;
        for _ in 0..count {
            let address = self.rings.cq.read(self.cq_consumer);
            let Some(address) = address.checked_sub(self.tx_registration.metadata_len() as u64)
            else {
                failure = Some(self.invalid(io::Error::other("CQ address precedes TX prefix")));
                break;
            };
            let owner = match self.ledger.complete_tx(address) {
                Ok(owner) => owner,
                Err(error) => {
                    failure =
                        Some(self.invalid(self.ledger_error("complete_tx", Some(address), error)));
                    break;
                }
            };
            let Some(TxOwnerSlot::Occupied { remaining, .. }) =
                self.sidecar.slots.get_mut(owner as usize)
            else {
                failure =
                    Some(self.invalid(io::Error::other("CQ owner has no retained TX sidecar")));
                break;
            };
            *remaining -= 1;
            if *remaining == 0 {
                if owners != 0 && owner <= indices[owners - 1] {
                    sorted = false;
                }
                indices[owners] = owner;
                owners += 1;
            }
            let slot = address as usize / FRAME_SIZE - self.config.rx_frames;
            self.tx_free[usize::from(slot >= self.config.control_frames)] += 1;
            self.cq_consumer = self.cq_consumer.wrapping_add(1);
            increment(&mut self.counters.completed);
            completed += 1;
        }
        self.rings.cq.publish_consumer(self.cq_consumer);
        let indices = &mut indices[..owners];
        if !sorted {
            indices.sort_unstable();
        }
        let cleanup = CompletedOwners {
            sidecar: &mut self.sidecar,
            indices,
        };
        {
            let mut outputs: [Option<&mut L>; 64] = std::array::from_fn(|_| None);
            let mut slots = &mut *cleanup.sidecar.slots;
            let mut start = 0;
            for (output, &index) in outputs.iter_mut().zip(cleanup.indices) {
                let index = index as usize;
                let (_, suffix) = slots.split_at_mut(index - start);
                let (slot, suffix) = suffix.split_first_mut().expect("completed sidecar index");
                let TxOwnerSlot::Occupied { retained, .. } = slot else {
                    unreachable!("completed TX sidecar");
                };
                *output = Some(retained);
                slots = suffix;
                start = index + 1;
            }
            release(&mut outputs[..owners]);
        }
        drop(cleanup);
        match failure {
            Some(error) => Err(error),
            None => Ok(completed),
        }
    }
}

/// TX-only access during a borrowed receive callback; never releases or mutates RX storage.
pub struct TxSink<'a, L> {
    pub(super) port: &'a mut Port<L>,
}

impl<L> TxSink<'_, L> {
    pub fn tx_credit(&self, class: TxClass) -> bool {
        self.port.tx_credit(class)
    }

    pub fn tx_packet_credit(&self, class: TxClass, length: usize) -> bool {
        self.port.tx_packet_credit(class, length)
    }

    pub fn transmit_segments(
        &mut self,
        class: TxClass,
        segments: &[&[u8]],
        retained: L,
    ) -> io::Result<()> {
        self.port.transmit_segments(class, segments, retained)
    }

    pub fn transmit_with(
        &mut self,
        class: TxClass,
        frame: TxFrame,
        retained: L,
        writer: impl FnOnce(&L, &mut [&mut [u8]]) -> io::Result<()>,
    ) -> io::Result<()> {
        self.port.transmit_with(class, frame, retained, writer)
    }
}
