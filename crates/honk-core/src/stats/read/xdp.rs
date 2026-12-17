use crate::stats::xdp::{
    DNS_DECISIONS, Diagnostics, DnsProjectionState,
    wire::{Decimal, Fields, fields, millis},
};
use serde::{Serialize, Serializer, ser::SerializeMap};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

impl DnsProjectionState {
    fn label(self) -> &'static str {
        match self {
            Self::Disabled => "disabled_by_config",
            Self::NoDomainRules => "inactive_no_domain_rules",
            Self::Staged => "staged_closed",
            Self::Active => "active_tcp_udp",
            Self::Closed => "closed",
            Self::Fallback(_) => "degraded_fallback",
        }
    }
}

pub(crate) struct XdpWire(pub(crate) Arc<Diagnostics>, pub(crate) bool);

struct Queues<'a> {
    diagnostics: &'a Diagnostics,
    count: usize,
    budget: usize,
    truncated: std::cell::Cell<bool>,
}

impl Serialize for Queues<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut remaining = self.budget;
        s.collect_seq((0..self.count).map_while(|i| {
            let q = self.diagnostics.state.lock().queues[i];
            let bytes =
                crate::api::encoded_len(&q, usize::MAX).expect("numeric queue observation") + 1;
            if bytes > remaining {
                self.truncated.set(true);
                return None;
            }
            remaining -= bytes;
            Some(q)
        }))
    }
}

impl Serialize for XdpWire {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let Self(d, full) = self;
        let state = d.state.lock();
        let (lifecycle, changed_at, count) =
            (state.lifecycle, state.changed_at, state.queues.len());
        let (dns, decisions) = (state.dns, state.dns_decisions);
        let workers = state.workers.to_vec();
        drop(state);
        let number = |v: &AtomicU64| Decimal(v.load(Ordering::Relaxed));
        let mut total = 0u64;
        // Freeze the cells and their total together; singleton workers still expose a zero row.
        let empty = Default::default();
        let handoffs: Vec<_> = d
            .handoffs
            .iter()
            .chain((d.handoffs.len() == 1).then_some(&empty))
            .map(|row| {
                row.each_ref().map(|c| {
                    let packets = number(&c.packets);
                    total = total.saturating_add(packets.0);
                    Fields([
                        ("l3_bytes", number(&c.bytes)),
                        ("packets", packets),
                        ("refused", number(&c.refused)),
                        ("refused_l3_bytes", number(&c.refused_bytes)),
                    ])
                })
            })
            .collect();
        let handoff_edges: Vec<_> = d
            .handoffs
            .iter()
            .map(|row| {
                row.each_ref().map(|c| {
                    Fields([
                        ("no_cell", number(&c.no_cell)),
                        ("mailbox_full", number(&c.mailbox_full)),
                        ("mailbox_closed", number(&c.mailbox_closed)),
                        ("received", number(&c.received)),
                        ("close_drained", number(&c.close_drained)),
                    ])
                })
            })
            .collect();
        let mut out = s.serialize_map(None)?;
        fields! { out;
            cross_worker_handoffs: Decimal(total),
            direct_attach_fallback: number(&d.direct_attach_fallback),
            direct_attach_fallback_failed: number(&d.direct_attach_fallback_failed),
            dispatch_dropped: number(&d.dispatch_dropped),
            dns_decisions: decisions.map(|v| Fields::<_, { DNS_DECISIONS.len() }>(std::array::from_fn(|i| (DNS_DECISIONS[i].0, v[i].map(Decimal))))),
            dns_projection_counters: dns.counters,
            dns_projection_reason: match dns.state { DnsProjectionState::Fallback(reason) => Some(reason), _ => None },
            dns_projection_state: dns.state.label(),
        }
        // Size the frozen worker rows, not a second read of live atomics. The
        // remaining fixed keys (including the full DNS dictionary) fit in 4 KiB.
        fields! { out; handoff_edges: handoff_edges, worker_edges: workers }
        let reserve = if *full {
            4096 + crate::api::encoded_len(&(&handoffs, &handoff_edges, &workers), usize::MAX)
                .expect("numeric worker observations")
        } else {
            0
        };
        fields! { out; handoffs: handoffs, notrack_observed: d.notrack_observed(), ownership_dir_full: number(&d.worker_pressure[0]), queue_count: count }
        let queues = Queues {
            diagnostics: d,
            count,
            budget: (64usize * 1024).saturating_sub(reserve),
            truncated: false.into(),
        };
        if *full {
            fields! { out; queues: queues }
        }
        fields! { out; remote_backpressure: number(&d.worker_pressure[2]), state: lifecycle, state_changed_at_unix_ms: millis(changed_at) }
        if *full {
            fields! { out; truncated: queues.truncated.get() }
        }
        fields! { out; udp_reply_queue_full: number(&d.worker_pressure[1]), would_pass_dns: dns.would_pass.map(Decimal) }
        out.end()
    }
}
