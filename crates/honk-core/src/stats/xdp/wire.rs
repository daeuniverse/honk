use super::*;
use serde::{Serialize, Serializer, ser::SerializeMap};

struct Decimal<T>(T);
impl<T: std::fmt::Display> Serialize for Decimal<T> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&self.0)
    }
}

struct Fields<T, const N: usize>([(&'static str, T); N]);
impl<T: Serialize, const N: usize> Serialize for Fields<T, N> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_map(self.0.iter().map(|(k, v)| (k, v)))
    }
}

fn millis(at: SystemTime) -> Option<Decimal<u128>> {
    at.duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .map(|d| Decimal(d.as_millis()))
}

// Emit directly in the order used by both HTTP APIs; never build a JSON object tree.
macro_rules! fields {
    ($map:ident; $($key:ident: $value:expr),+ $(,)?) => { $($map.serialize_entry(stringify!($key), &$value)?;)+ };
}

impl Serialize for QueueObservation {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut row = serializer.serialize_map(None)?;
        let ring = |consumer, producer| Fields([("consumer", consumer), ("producer", producer)]);
        fields! { row;
            attachment_generation: Decimal(self.attachment),
            attempted_at_unix_ms: self.attempted_at.and_then(millis),
            frames: Fields([("bulk",self.bulk_frames),("control",self.control_frames),("rx",self.rx_frames)]),
            ifindex: self.ifindex,
            last_success_at_unix_ms: self.succeeded_at.and_then(millis),
            mode: if self.zero_copy { "zerocopy" } else { "copy" },
            namespace_cookie: Decimal(self.namespace),
            queue_id: self.queue,
            ring_capacity: self.ring_capacity,
            rings: self.rings.map(|r| Fields([("cq",ring(r.cq_consumer,r.cq_producer)),("fill",ring(r.fill_consumer,r.fill_producer)),("rx",ring(r.rx_consumer,r.rx_producer)),("tx",ring(r.tx_consumer,r.tx_producer))])),
            sequence: Decimal(self.sequence),
            socket: self.socket.map(|s| Fields([
                ("rx_dropped",Decimal(s.rx_dropped)), ("rx_fill_ring_empty_descs",Decimal(s.rx_fill_ring_empty_descs)),
                ("rx_invalid_descs",Decimal(s.rx_invalid_descs)), ("rx_ring_full",Decimal(s.rx_ring_full)),
                ("tx_invalid_descs",Decimal(s.tx_invalid_descs)), ("tx_ring_empty_descs",Decimal(s.tx_ring_empty_descs))])),
            socket_available: self.socket.is_some(),
            socket_errno: self.errno,
            socket_error: (self.attempted_at.is_some() && self.socket.is_none()).then_some("statistics_unavailable"),
            socket_read_errors: Decimal(self.read_errors),
        }
        row.end()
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
                crate::json::encoded_len(&q, usize::MAX).expect("numeric queue observation") + 1;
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
        let bank = full.then(|| state.dns_bank.upgrade()).flatten();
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
        let mut out = s.serialize_map(None)?;
        fields! { out;
            cross_worker_handoffs: Decimal(total),
            direct_attach_fallback: number(&d.direct_attach_fallback),
            direct_attach_fallback_failed: number(&d.direct_attach_fallback_failed),
            dns_decisions: decisions.map(|v| Fields::<_, { DNS_DECISIONS.len() }>(std::array::from_fn(|i| (DNS_DECISIONS[i].0, v[i].map(Decimal))))),
            dns_projection_counters: dns.counters,
            dns_projection_reason: match dns.state { DnsProjectionState::Fallback(reason) => Some(reason), _ => None },
            dns_projection_state: dns.state.label(),
        }
        let reserve = if bank.is_some() || decisions.is_some() {
            5120
        } else {
            2048
        };
        if let Some(bank) = bank {
            let mut realms = [(0, 0); 64];
            let n = bank.realm_revocations(&mut realms);
            fields! { out; dns_realm_revocations: realms[..n] }
        }
        fields! { out; handoffs: handoffs, ownership_dir_full: number(&d.worker_pressure[0]), queue_count: count }
        let queues = Queues {
            diagnostics: d,
            count,
            budget: 64 * 1024 - reserve,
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
