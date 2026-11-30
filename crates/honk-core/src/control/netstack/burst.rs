use super::*;
use crate::xdp::ReturnPath;
use honk_netstack::{BurstStop, MAX_TX_BURST};

pub(crate) struct BulkTarget {
    id: FlowId,
    slot: usize,
    peer: usize,
    scope: ScopeId,
    pub(crate) address: IpAddr,
    pub(crate) path: ReturnPath,
}

impl PacketDriver {
    pub(crate) fn bulk_target(&mut self) -> Option<BulkTarget> {
        if self.scope.local_failed() {
            return None;
        }
        let inner = &mut self.local.as_mut()?.inner;
        if inner.rights != Rights::Driven
            || inner.aborted
            || inner.finished
            || inner.queue_offset(Some(TxClass::Bulk)).is_some()
        {
            return None;
        }
        let (id, address) = inner.stack.as_ref()?.sole_bulk_tcp()?;
        let slot = inner.slot_index(id)?;
        let flow = inner.slots[slot].as_ref()?;
        if !flow.accepted || !flow.app_open || flow.retiring || flow.client.ip() != address {
            return None;
        }
        let held = inner.output_peer(OutputTarget {
            slot: Some(slot),
            address,
        })?;
        if !held.learned() {
            return None;
        }
        let path = held.original_path();
        let peer = inner.slots[slot].as_ref()?.peer_cell?;
        Some(BulkTarget {
            id,
            slot,
            peer,
            scope: self.scope.scope(),
            address,
            path,
        })
    }

    /// This path is exclusive to a local device owner. Shared drivers keep the
    /// scalar lock/unlock boundary and never invoke the L2 writer under a scope lock.
    pub(crate) fn materialize_burst_into(
        &mut self,
        now: Instant,
        target: BulkTarget,
        frames: &mut [&mut [u8]],
        publish: impl FnMut(usize, honk_netstack::Transmit, OutputOwner) -> io::Result<()>,
    ) -> io::Result<(usize, bool)> {
        let inner = &mut self.local.as_mut().expect("local bulk output target").inner;
        inner.install_burst(&self.scope, now, target, frames, publish)
    }
}

struct ScopeBurst<'a> {
    ledger: &'a mut FrameLedger<Option<FlowId>>,
    outputs: &'a mut usize,
    leases: [Option<FrameLease>; MAX_TX_BURST],
    grant: usize,
    funded: usize,
    installed: usize,
}
impl Drop for ScopeBurst<'_> {
    fn drop(&mut self) {
        for lease in self.leases[self.installed..self.funded]
            .iter()
            .rev()
            .flatten()
        {
            self.ledger
                .cancel_tx(*lease)
                .expect("unpublished scope reservation");
        }
        *self.outputs -= self.grant - self.installed;
    }
}

impl Inner {
    fn install_burst(
        &mut self,
        scope: &PacketScope,
        now: Instant,
        target: BulkTarget,
        frames: &mut [&mut [u8]],
        mut publish: impl FnMut(usize, honk_netstack::Transmit, OutputOwner) -> io::Result<()>,
    ) -> io::Result<(usize, bool)> {
        let max = frames.len().min(MAX_TX_BURST);
        if max == 0 {
            return Ok((0, false));
        }
        let frame_size = self.frame_size;
        if frames[..max].iter().any(|f| f.len() != frame_size) {
            return Err(invalid("invalid burst L3 frame size"));
        }
        let flow = self.slots[target.slot]
            .as_mut()
            .expect("original local bulk flow");
        let peer = self.peers[target.peer]
            .as_ref()
            .expect("retained local bulk peer");
        if scope.scope() != target.scope
            || flow.id != target.id
            || peer.original_path() != target.path
            || peer.address() != target.address
        {
            return Err(invalid("stale local bulk target"));
        }
        flow.outputs += max;
        let mut credit = ScopeBurst {
            ledger: &mut self.ledger,
            outputs: &mut flow.outputs,
            leases: [None; MAX_TX_BURST],
            grant: max,
            funded: 0,
            installed: 0,
        };
        for cell in &mut credit.leases[..max] {
            match credit.ledger.reserve_tx(TxClass::Bulk) {
                Ok(lease) => {
                    *cell = Some(lease);
                    credit.funded += 1;
                }
                Err(
                    honk_datapath::buffer::LedgerError::NoFrame
                    | honk_datapath::buffer::LedgerError::NoDescriptor,
                ) => break,
                Err(e) => return Err(io::Error::other(e)),
            }
        }
        if credit.funded == 0 {
            return Ok((0, false));
        }
        let mut pins = peer
            .reserve_pins(credit.funded)
            .ok_or_else(|| io::Error::other("local peer pins exhausted"))?;
        let mut error = None;
        let stack = self.stack.as_mut().expect("live bulk TCP stack");
        let (count, stop) = stack.poll_transmit_burst(
            now,
            self.cpu_tx_caps,
            false,
            &mut frames[..credit.funded],
            |i, bytes, tx, fragment| {
                assert_eq!(tx.flow, Some(target.id));
                assert!(fragment.is_none());
                debug_assert_eq!(
                    honk_netstack::wire::packet_addresses(bytes).unwrap().1,
                    target.address
                );
                let lease = credit.leases[i].expect("reserved scope frame");
                credit
                    .ledger
                    .submit_tx(lease, tx.len, tx.flow)
                    .expect("validated scope frame");
                if let Some(source) = tx.source {
                    self.source_work.retain_output(source);
                }
                self.output_peers[lease.address() as usize / frame_size] = Some(target.address);
                credit.installed += 1;
                let owner = OutputOwner {
                    scope: scope.clone(),
                    queued: Some(QueuedOwner {
                        lease,
                        flow: tx.flow,
                        source: tx.source,
                        class: TxClass::Bulk,
                    }),
                    bytes: None,
                    local_peer: Some(pins.take()),
                };
                error = publish(i, tx, owner).err();
                error.is_none()
            },
        );
        drop(credit);
        self.drain_half_open();
        if let Some(error) = error {
            return Err(error);
        }
        match stop {
            BurstStop::Idle | BurstStop::Deferred => self.note_empty_output_class(TxClass::Bulk),
            BurstStop::Limit => {}
            BurstStop::NeedsIcmp | BurstStop::BufferTooSmall => {
                return Err(invalid("inconsistent local TCP burst outcome"));
            }
        }
        Ok((count, matches!(stop, BurstStop::Limit)))
    }
}
