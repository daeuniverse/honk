use crate::{
    degradations::{Degradation, Degradations, Notify},
    stats::{OutboundKind, StatsManager},
};
use std::sync::atomic::Ordering;

impl Degradations {
    pub(crate) fn snapshot(&self) -> Vec<Degradation> {
        self.entries.lock().iter().flatten().cloned().collect()
    }

    /// Runs `notify` after every change; it must not call back into the registry.
    pub(crate) fn set_notify(&self, notify: Notify) {
        *self.notify.lock() = Some(notify);
    }
}

pub(crate) struct NativeOutboundCounters {
    pub(crate) name: String,
    pub(crate) kind: OutboundKind,
    pub(crate) active_connections: u64,
    pub(crate) total_connections: u64,
    pub(crate) upload_bytes: u64,
    pub(crate) download_bytes: u64,
    pub(crate) errors: u64,
}

impl StatsManager {
    pub(crate) fn traffic_totals(&self) -> Option<(u64, u64)> {
        self.counters
            .by_kind
            .iter()
            .flat_map(|trackers| trackers.iter())
            .try_fold((0u64, 0u64), |(tx, rx), tracker| {
                Some((
                    tx.checked_add(tracker.tx_bytes.load(Ordering::Relaxed))?,
                    rx.checked_add(tracker.rx_bytes.load(Ordering::Relaxed))?,
                ))
            })
    }

    pub(crate) fn native_snapshot(&self) -> Vec<NativeOutboundCounters> {
        let mut snapshot = Vec::new();
        for kind in [
            OutboundKind::Builtin,
            OutboundKind::Node,
            OutboundKind::Group,
        ] {
            for entry in &self.counters.by_kind[kind as usize] {
                snapshot.push(NativeOutboundCounters {
                    name: entry.key().clone(),
                    kind,
                    active_connections: entry.active_connections.load(Ordering::Relaxed),
                    total_connections: entry.total_connections.load(Ordering::Relaxed),
                    upload_bytes: entry.tx_bytes.load(Ordering::Relaxed),
                    download_bytes: entry.rx_bytes.load(Ordering::Relaxed),
                    errors: entry.errors.load(Ordering::Relaxed),
                });
            }
        }
        snapshot.sort_unstable_by(|a, b| {
            a.name
                .cmp(&b.name)
                .then_with(|| a.kind.as_str().cmp(b.kind.as_str()))
        });
        snapshot
    }
}

impl OutboundKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Builtin => "builtin",
            Self::Node => "node",
            Self::Group => "group",
        }
    }
}
