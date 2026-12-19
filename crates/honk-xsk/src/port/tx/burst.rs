use super::*;
use honk_netstack::MAX_TX_BURST;

#[derive(Clone, Copy)]
struct Reserved {
    lease: FrameLease,
    slot: u32,
    pad_from: u8,
}

/// Ordered publication frontier for exclusively borrowed, unpublished UMEM frames.
pub struct GeneratedTx<'a, L> {
    port: &'a mut Port<L>,
    frames: [Option<Reserved>; MAX_TX_BURST],
    funded: usize,
    committed: usize,
    max_length: usize,
    class: TxClass,
}

impl<L> GeneratedTx<'_, L> {
    /// Install the exact owner and descriptor of the next completed frame.
    #[inline]
    pub fn publish(&mut self, frame: TxFrame, retained: L) -> io::Result<()> {
        let length = frame.len;
        if self.committed == self.funded || !(14..=self.max_length).contains(&length) {
            return Err(invalid_config("invalid generated prefix extent"));
        }
        let r = self.frames[self.committed].as_mut().expect("funded prefix");
        let checksum = frame.checksum(self.port.tx_registration, 1)?;
        let prefix = self.port.tx_registration.metadata_len();
        if prefix != 0 {
            self.port
                .umem
                .write_tx_prefix(r.lease.address(), checksum)?;
        }
        let wire = length.max(60);
        let addr = self.port.submit_tx_lease(r.lease, wire, r.slot)?;
        self.port.sidecar.slots[r.slot as usize] = TxOwnerSlot::Occupied {
            remaining: 1,
            retained,
        };
        self.port
            .rings
            .tx
            .as_mut()
            .expect("reserved TX burst")
            .write(
                self.port.tx_producer,
                Descriptor {
                    addr: addr + prefix as u64,
                    len: wire as u32,
                    options: u32::from(checksum.is_some()) << 1,
                },
            );
        if length < 60 {
            r.pad_from = length as u8;
        }
        self.committed += 1;
        self.port.commit_tx_packet(self.class, 1)
    }
}

impl<L> Drop for GeneratedTx<'_, L> {
    fn drop(&mut self) {
        // No ring observation or backend producer publication is possible while the
        // callback holds mutable frame slices. Pad only after those borrows end.
        for r in self.frames[..self.committed]
            .iter()
            .flatten()
            .filter(|r| r.pad_from != 0)
        {
            let start = usize::from(r.pad_from);
            let ptr = self
                .port
                .umem
                .frame_pointer(
                    r.lease.address() + (self.port.tx_registration.metadata_len() + start) as u64,
                    60 - start,
                )
                .expect("reserved Ethernet padding");
            // SAFETY: this exact suffix is within the checked frame, still unpublished.
            unsafe { std::ptr::write_bytes(ptr, 0, 60 - start) };
        }
        for r in self.frames[self.committed..self.funded]
            .iter()
            .rev()
            .flatten()
        {
            self.port
                .cancel_tx_lease(r.lease)
                .unwrap_or_else(|error| panic!("unpublished burst lease: {error}"));
            self.port.sidecar.release(r.slot);
        }
        let tx = &mut self.port.tx_counts[class_index(self.class)];
        tx.burst_empty_or_short_cancelled = tx
            .burst_empty_or_short_cancelled
            .saturating_add((self.funded - self.committed) as u64);
        if std::thread::panicking() {
            self.port.close();
        }
    }
}

impl<L> Port<L> {
    /// Reserve independent single-frame TX credits. The callback can publish a
    /// prefix and stop at any frame; an unwind closes admission without wakeup I/O.
    pub fn transmit_generated_burst<R>(
        &mut self,
        class: TxClass,
        max_length: usize,
        max_packets: usize,
        generate: impl FnOnce(&mut [&mut [u8]], &mut GeneratedTx<'_, L>) -> io::Result<R>,
    ) -> io::Result<R> {
        self.require_tx()?;
        if self.tx_batch_active {
            return self.generate_reserved(class, max_length, max_packets, generate);
        }
        let (work, kick) = self.transmit_batch(|port| {
            port.generate_reserved(class, max_length, max_packets, generate)
        });
        let value = work?;
        kick?;
        Ok(value)
    }

    fn generate_reserved<R>(
        &mut self,
        class: TxClass,
        max_length: usize,
        max_packets: usize,
        generate: impl FnOnce(&mut [&mut [u8]], &mut GeneratedTx<'_, L>) -> io::Result<R>,
    ) -> io::Result<R> {
        let (padded, segments) = self.tx_packet_layout(max_length)?;
        if segments != 1 || max_packets == 0 {
            return Err(invalid_config("invalid single-frame burst"));
        }
        let want = max_packets.min(MAX_TX_BURST);
        let used = self.tx_used(want).map_err(|error| self.invalid(error))?;
        let n = want
            .min(self.tx_free[class_index(class)])
            .min((self.config.ring_size - used) as usize);
        let mut batch = GeneratedTx {
            port: self,
            frames: [None; MAX_TX_BURST],
            funded: 0,
            committed: 0,
            max_length,
            class,
        };
        let mut frames: [&mut [u8]; MAX_TX_BURST] = std::array::from_fn(|_| &mut [][..]);
        for out in &mut frames[..n] {
            if batch.port.closed.get() || batch.port.sidecar.free == NO_TX_OWNER {
                break;
            }
            let lease = match batch.port.ledger.reserve_tx(class) {
                Ok(lease) => lease,
                Err(LedgerError::NoFrame | LedgerError::NoDescriptor) => break,
                Err(error) => {
                    return Err(batch.port.invalid(batch.port.ledger_error(
                        "reserve_tx",
                        None,
                        error,
                    )));
                }
            };
            let slot = batch
                .port
                .sidecar
                .reserve_slot()
                .expect("checked free sidecar");
            batch.frames[batch.funded] = Some(Reserved {
                lease,
                slot,
                pad_from: 0,
            });
            batch.funded += 1;
            let ptr = batch
                .port
                .umem
                .frame_pointer(
                    lease.address() + batch.port.tx_registration.metadata_len() as u64,
                    padded,
                )
                .map_err(|e| batch.port.invalid(e))?;
            // SAFETY: each live reservation owns a distinct aligned UMEM chunk. The
            // callback cannot observe the Port or publish its producer while borrowing.
            *out = unsafe { std::slice::from_raw_parts_mut(ptr, max_length) };
        }
        if batch.funded == 0 {
            increment(&mut batch.port.tx_counts[class_index(class)].port_would_block);
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }
        generate(&mut frames[..batch.funded], &mut batch)
    }
}
