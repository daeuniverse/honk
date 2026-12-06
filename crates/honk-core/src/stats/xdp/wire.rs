use super::*;
use serde::{Serialize, Serializer, ser::SerializeMap};

pub(in crate::stats) struct Decimal<T>(pub(in crate::stats) T);
impl<T: std::fmt::Display> Serialize for Decimal<T> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&self.0)
    }
}

pub(in crate::stats) struct Fields<T, const N: usize>(pub(in crate::stats) [(&'static str, T); N]);
impl<T: Serialize, const N: usize> Serialize for Fields<T, N> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_map(self.0.iter().map(|(k, v)| (k, v)))
    }
}

pub(in crate::stats) fn millis(at: SystemTime) -> Option<Decimal<u128>> {
    at.duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .map(|d| Decimal(d.as_millis()))
}

// Emit directly in the order used by both HTTP APIs; never build a JSON object tree.
macro_rules! fields {
    ($map:ident; $($key:ident: $value:expr),+ $(,)?) => { $($map.serialize_entry(stringify!($key), &$value)?;)+ };
}

pub(in crate::stats) use fields;

impl Serialize for QueueObservation {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut row = serializer.serialize_map(None)?;
        let ring = |consumer, producer| Fields([("consumer", consumer), ("producer", producer)]);
        self::fields! { row;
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
