use std::{ops::Range, time::Instant};

use quiche::{SendInfo, SendMode};

use super::core::QuicConnCore;
use crate::quic::gso_transmit_segments;

pub(crate) struct FlatSegMeta {
    pub bytes: Range<usize>,
    pub info: SendInfo,
}

#[derive(Default)]
pub(crate) struct TxBatch {
    pub slab: Vec<u8>,
    pub used: usize,
    #[cfg(all(test, any(target_os = "linux", target_os = "android")))]
    pub stream_data: bool,
    pub segs: Vec<FlatSegMeta>,
    pub next_seg_idx: usize,
    pub gso_stride: Option<u16>,
}

impl TxBatch {
    pub(crate) fn ready_prefix(&self, now: Instant) -> &[FlatSegMeta] {
        let rest = &self.segs[self.next_seg_idx..];
        &rest[..rest.iter().take_while(|seg| seg.info.at <= now).count()]
    }
}

impl QuicConnCore {
    pub(super) fn submitted(
        &mut self,
        batch: &mut TxBatch,
        count: usize,
        bytes: usize,
        calls: u64,
        gso: bool,
    ) {
        self.gso_enabled = gso;
        self.udp.tx.ios += calls;
        if bytes != 0 {
            self.udp.tx.bytes += bytes as u64;
            self.udp.tx.datagrams += count as u64;
        }
        batch.next_seg_idx += count;
    }

    /// Retain the original ciphertext, path and timestamp through a short submit.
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
        batch.used = 0;
        #[cfg(all(test, any(target_os = "linux", target_os = "android")))]
        {
            batch.stream_data = false;
        }
        batch.next_seg_idx = 0;
        batch.gso_stride = None;
        let mut deadline = None;
        let mut limit = max_segs;
        if self.gso_enabled {
            limit = gso_transmit_segments(true, limit);
        }
        let path_mtu = self.conn.max_send_udp_payload_size();
        let mtu = usize::from(self.max_udp_payload_size).max(path_mtu);
        let budget = self.conn.send_quantum().max(mtu).min(u16::MAX.into());
        for _ in 0..limit {
            let c = &self.conn;
            let release = c.get_next_release_time();
            let urgent = c.has_urgent_send();
            deadline = release
                .filter(|r| !urgent && !r.can_burst())
                .and_then(|r| r.time(now));
            // A peer that discarded Handshake keys can discard a coalesced DATAGRAM too.
            let probe = urgent && c.is_established() && !c.is_handshake_confirmed();
            let mode = match deadline {
                None if !probe => SendMode::Normal,
                _ => SendMode::ControlOnly,
            };
            let first = batch.segs.first();
            if first.is_some()
                && (mode == SendMode::ControlOnly
                    || !release.is_some_and(|r| r.can_burst() || r.time(now).is_none())
                        && self.conn.gcongestion_enabled() != Some(false))
            {
                break;
            }
            let offset = batch.used;
            let gso_head = first.filter(|_| self.gso_enabled);
            let stride = gso_head.map_or(mtu, |s| s.bytes.len());
            if budget - offset < stride {
                break;
            }
            if offset + stride > batch.slab.len() {
                batch.slab.resize(offset + stride, 0);
            }
            let result = self.conn.send_on_path_with_meta_at(
                &mut batch.slab[offset..offset + stride],
                first.map(|s| s.info.from),
                first.map(|s| s.info.to),
                now,
                mode,
                |_, _| {
                    #[cfg(all(test, any(target_os = "linux", target_os = "android")))]
                    {
                        batch.stream_data = true;
                    }
                },
            );
            let (len, info) = match result {
                Err(quiche::Error::Done) => break,
                Err(quiche::Error::BufferTooShort) if self.gso_enabled && first.is_some() => break,
                other => other?,
            };
            batch.used += len;
            batch.segs.push(FlatSegMeta {
                bytes: offset..offset + len,
                // quiche's post-charge timestamp describes the next release, not this packet.
                info: SendInfo { at: now, ..info },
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
        if deadline.is_none() && !self.conn.has_urgent_send() {
            let release = self.conn.get_next_release_time();
            deadline = release.filter(|r| !r.can_burst()).and_then(|r| r.time(now));
        }
        Ok(deadline)
    }
}
