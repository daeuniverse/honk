use std::{ops::Range, time::Instant};

use quiche::{SendInfo, SendMode};

use super::{
    core::QuicConnCore,
    receipts::{ReceiptNotifications, SendReceipts, StreamRange},
};
use crate::quic::gso_transmit_segments;

pub(crate) struct FlatSegMeta {
    pub bytes: Range<usize>,
    pub info: SendInfo,
    pub stream_ranges: Range<usize>,
}

#[derive(Default)]
pub(crate) struct TxBatch {
    pub slab: Vec<u8>,
    pub segs: Vec<FlatSegMeta>,
    pub ranges: Vec<StreamRange>,
    pub next_seg_idx: usize,
    pub gso_stride: Option<u16>,
}

impl TxBatch {
    pub(crate) fn ready_prefix(&self, now: Instant) -> &[FlatSegMeta] {
        let rest = &self.segs[self.next_seg_idx..];
        &rest[..rest.iter().take_while(|seg| seg.info.at <= now).count()]
    }

    pub(crate) fn commit_prefix(
        &mut self,
        receipts: &mut SendReceipts,
        count: usize,
        confirmed: bool,
    ) -> ReceiptNotifications {
        let end = self.next_seg_idx + count;
        let notifications = receipts.confirm_committed(
            self.segs[self.next_seg_idx..end]
                .iter()
                .flat_map(|seg| &self.ranges[seg.stream_ranges.clone()]),
            confirmed,
        );
        self.next_seg_idx = end;
        notifications
    }
}

impl QuicConnCore {
    pub(super) fn submitted(
        &mut self,
        batch: &mut TxBatch,
        count: usize,
        confirmed: bool,
        bytes: usize,
        calls: u64,
        gso: bool,
    ) -> ReceiptNotifications {
        self.gso_enabled = gso;
        self.udp.tx.ios += calls;
        if bytes != 0 {
            self.udp.tx.bytes += bytes as u64;
            self.udp.tx.datagrams += count as u64;
        }
        batch.commit_prefix(&mut self.receipts, count, confirmed)
    }

    /// `batch` retains the original ciphertext, path, timestamp and ranges through a short submit.
    pub(crate) fn pack_tx_batch_at(
        &mut self,
        batch: &mut TxBatch,
        now: Instant,
        max_segs: usize,
    ) -> quiche::Result<Option<Instant>> {
        if let Some(pending) = batch.segs.get(batch.next_seg_idx) {
            return Ok((pending.info.at > now).then_some(pending.info.at));
        }
        batch.segs.clear();
        batch.slab.clear();
        batch.ranges.clear();
        batch.next_seg_idx = 0;
        batch.gso_stride = None;
        let mut deadline = None;
        let limit = if self.gso_enabled {
            gso_transmit_segments(true, max_segs)
        } else {
            max_segs
        };
        let path_mtu = self.conn.max_send_udp_payload_size();
        let mtu = usize::from(self.config.max_udp_payload_size).max(path_mtu);
        let budget = self.conn.send_quantum().max(mtu).min(u16::MAX.into());
        let track_receipts = !self.receipts.is_empty();
        for _ in 0..limit {
            let release = self.conn.get_next_release_time();
            let urgent = self.conn.has_urgent_send();
            let blocked_until = release
                .filter(|r| !r.can_burst())
                .and_then(|r| r.time(now))
                .filter(|_| !urgent);
            if let Some(t) = blocked_until {
                deadline = Some(t);
            }
            let mode = if blocked_until.is_some() {
                SendMode::ControlOnly
            } else {
                SendMode::Normal
            };
            let first = batch.segs.first();
            if first.is_some()
                && (mode == SendMode::ControlOnly
                    || !release.is_some_and(|r| r.can_burst() || r.time(now).is_none())
                        && self.conn.gcongestion_enabled() != Some(false))
            {
                break;
            }
            let offset = batch.slab.len();
            let stride = first
                .filter(|_| self.gso_enabled)
                .map_or(mtu, |s| s.bytes.len());
            if budget - offset < stride {
                break;
            }
            batch.slab.resize(offset + stride, 0);
            let start = batch.ranges.len();
            let result = self.conn.send_on_path_with_meta_at(
                &mut batch.slab[offset..],
                first.map(|s| s.info.from),
                first.map(|s| s.info.to),
                now,
                mode,
                |id, range| {
                    if track_receipts {
                        batch.ranges.push((id, range));
                    }
                },
            );
            let (len, info) = match result {
                Ok(sent) => sent,
                Err(err) => {
                    batch.slab.truncate(offset);
                    batch.ranges.truncate(start);
                    if err == quiche::Error::Done
                        || self.gso_enabled
                            && first.is_some()
                            && err == quiche::Error::BufferTooShort
                    {
                        break;
                    }
                    return Err(err);
                }
            };
            batch.slab.truncate(offset + len);
            batch.segs.push(FlatSegMeta {
                bytes: offset..offset + len,
                // quiche's post-charge timestamp describes the next release, not this packet.
                info: SendInfo { at: now, ..info },
                stream_ranges: start..batch.ranges.len(),
            });
            if self.gso_enabled && batch.segs.len() > 1 {
                batch.gso_stride = Some(stride as u16);
            }
            if mode == SendMode::ControlOnly
                || self.gso_enabled && (len < path_mtu || batch.segs.len() > 1 && len < stride)
            {
                break;
            }
        }
        Ok(deadline.or_else(|| {
            (!self.conn.has_urgent_send())
                .then(|| {
                    self.conn
                        .get_next_release_time()
                        .filter(|r| !r.can_burst())?
                        .time(now)
                })
                .flatten()
        }))
    }
}
