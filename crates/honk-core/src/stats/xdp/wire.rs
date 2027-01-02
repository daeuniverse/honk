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

// All edge counters, including those from other crates, have the same wire type.
macro_rules! numbers {
    ($value:expr; $($field:ident),+ $(,)?) => {
        Fields([$( (stringify!($field), Decimal($value.$field)) ),+])
    };
}

impl Serialize for ProtocolCounts {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        numbers!(self; udp, tcp, fragment, other).serialize(s)
    }
}

impl Serialize for IngressEdges {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut row = s.serialize_map(None)?;
        fields! { row;
            decode_rejected: Decimal(self.decode_rejected), invalid_l3: Decimal(self.invalid_l3),
            placement_miss: self.placement_miss, local_endpoint: self.local_endpoint,
            handoff_attempted: self.handoff_attempted, handoff_accepted: self.handoff_accepted,
            dispatch_failed: self.dispatch_failed, rx_would_block: self.rx_would_block,
            rx_out_of_memory: self.rx_out_of_memory, mailbox_received: self.mailbox_received,
            mailbox_would_block: self.mailbox_would_block, mailbox_out_of_memory: self.mailbox_out_of_memory,
        }
        row.end()
    }
}

macro_rules! worker_counters {
    ($row:ident, $sample:expr) => {
        fields! { $row;
            epoll: numbers!($sample.epoll; sleep_aborted, service_retry_1ms, driver_due, driver_deadline_sub_ms,
                driver_deadline_ms_or_more, pressure_1s, drain_deadline, idle_infinite,
                timeout, wake_eventfd, fd_events, eintr),
            direct_udp: $sample.direct_udp.map(|c| numbers!(c; send_batches, submitted_packets, gso_batches,
                gso_packets, retry_1ms_eagain, retry_1ms_ebusy, retry_skipped)),
        }
    };
}

impl Serialize for WorkerEdges {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut row = s.serialize_map(None)?;
        let [control, bulk] = self.tx.map(|tx| {
            numbers!(tx; emitted, published, port_would_block,
            scope_credit_exhausted, idle, burst_empty_or_short_cancelled, missing_peer_disposed)
        });
        fields! { row;
            ingress: self.ingress,
            tx: Fields([("control", control), ("bulk", bulk)]),
        }
        worker_counters!(row, self);
        row.end()
    }
}

impl Serialize for crate::stats::read::TunQueue {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut row = s.serialize_map(None)?;
        let backend = match self.backend {
            Some(honk_io::BackendKind::IoUring) => "io_uring",
            _ => "epoll",
        };
        fields! { row; queue_id: self.queue_id, udp_io_backend: backend }
        worker_counters!(row, self);
        row.end()
    }
}

impl Serialize for PortSample {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut row = s.serialize_map(None)?;
        let w = &self.wakeups;
        let pair = |dirs: [honk_xsk::WakeupCounters; 2]| {
            let [rx,tx] = dirs.map(|d| numbers!(d; checks, flag_set, issued, gate_suppressed, eagain, ebusy, enobufs, eintr));
            Fields([("rx", rx), ("tx", tx)])
        };
        fields! { row;
            counters: numbers!(self.counters; rx, rx_oversize_drops, fill, submitted, completed,
                published_packets, rx_kicks, tx_kicks, wakeup_errors, invalid),
            publication_count_unavailable: self.counters.publication_count_unavailable,
            wakeups: Fields([("refill",pair(w.refill)), ("rx_batch_exit",pair(w.rx_batch_exit)), ("tx_batch_exit",pair(w.tx_batch_exit)), ("standalone_or_drain",pair(w.standalone_or_drain))]),
        }
        row.end()
    }
}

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
            port: self.port,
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
