//! Per-connection state tracker for HTTP APIs and interrupting groups.
//!
//! Uses [`DashMap`] for concurrent-safe access from multiple tokio tasks
//! (accept loop, relay workers, and HTTP API handlers).

use dashmap::DashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::time::{Instant, SystemTime};

use std::net::{IpAddr, SocketAddr};
use tokio::sync::watch;

/// Sentinel for an unknown connection UID; zero is a valid owner.
pub const NO_UID: u32 = u32::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CloseOutcome {
    Closed,
    Gone,
    NotClosable,
    Failed,
}

/// Tally of one bulk close; `failed` means some retirement could not be confirmed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CloseSummary {
    pub(crate) closed: usize,
    pub(crate) skipped: usize,
    pub(crate) failed: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ClosePhase {
    Active,
    Closing,
    Closed,
    Failed,
}

pub(crate) struct CloseSignal(watch::Sender<ClosePhase>);

impl CloseSignal {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self(watch::channel(ClosePhase::Active).0))
    }

    fn claim(&self) -> bool {
        self.0.send_if_modified(|phase| {
            if *phase != ClosePhase::Active {
                return false;
            }
            *phase = ClosePhase::Closing;
            true
        })
    }

    pub(crate) async fn cancelled(&self) {
        let mut receiver = self.0.subscribe();
        let _ = receiver
            .wait_for(|phase| *phase != ClosePhase::Active)
            .await;
    }

    pub(crate) fn finish(&self, success: bool) {
        self.0.send_if_modified(|phase| {
            if matches!(*phase, ClosePhase::Closed | ClosePhase::Failed) {
                return false;
            }
            *phase = if success {
                ClosePhase::Closed
            } else {
                ClosePhase::Failed
            };
            true
        });
    }

    async fn completed(&self) -> CloseOutcome {
        let mut receiver = self.0.subscribe();
        match receiver
            .wait_for(|phase| matches!(phase, ClosePhase::Closed | ClosePhase::Failed))
            .await
        {
            Ok(phase) if *phase == ClosePhase::Closed => CloseOutcome::Closed,
            _ => CloseOutcome::Failed,
        }
    }
}

/// A dropped owner is not an acknowledgement of transport/backend cleanup.
pub(crate) struct CloseCompletion(pub(crate) Arc<CloseSignal>);

impl Drop for CloseCompletion {
    fn drop(&mut self) {
        self.0.finish(false);
    }
}

pub(crate) enum CloseAction {
    Tcp,
    Udp {
        pool: std::sync::Weak<crate::control::udp_endpoint::UdpEndpointPool>,
        scope: honk_datapath::ScopeId,
        packet_lineage: Option<std::num::NonZeroU64>,
        client: SocketAddr,
        destination: SocketAddr,
        token: u32,
        generation: u64,
    },
}

pub(crate) struct ConnectionOwner {
    pub(crate) signal: Arc<CloseSignal>,
    pub(crate) action: CloseAction,
    pub(crate) groups: Vec<String>,
}

struct TrackedConnection {
    entry: ConnectionEntry,
    owner: Option<Arc<ConnectionOwner>>,
}

pub(crate) struct SelectedConnection {
    id: uuid::Uuid,
    owner: Option<Arc<ConnectionOwner>>,
}

pub(crate) enum CloseRequest {
    Immediate(CloseOutcome),
    Pending(Arc<CloseSignal>),
}

impl CloseRequest {
    pub(crate) async fn wait(self) -> CloseOutcome {
        match self {
            Self::Immediate(outcome) => outcome,
            Self::Pending(signal) => signal.completed().await,
        }
    }
}

pub(crate) fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(ip) => ip
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(ip)),
        ip => ip,
    }
}

pub(crate) fn captured_groups(
    chain: &[String],
    leaf: &str,
    config: &honk_config::Config,
    native_ids: Option<&std::collections::HashMap<String, String>>,
) -> Vec<String> {
    chain
        .iter()
        .take(
            chain
                .len()
                .saturating_sub(usize::from(chain.last().is_some_and(|name| name == leaf))),
        )
        .filter_map(|name| {
            if let Some(ids) = native_ids {
                ids.get(name).cloned()
            } else {
                config
                    .groups
                    .iter()
                    .rev()
                    .find(|group| group.name == *name)
                    .map(|group| group.id.to_string())
            }
        })
        .collect()
}

/// Snapshot of a connection's state, safe to serialize and expose via API.
#[derive(Debug, Clone)]
pub struct ConnectionSnapshot {
    pub id: String,
    pub owner_uid: Option<u32>,
    pub source: String,
    pub destination: String,
    pub proxy: String,
    /// Matched routing rule (dae expression; "Fallback" = fallback).
    pub rule: String,
    /// Value that drove the match (sniffed domain or destination IP).
    pub rule_payload: String,
    /// Selection path, leaf-first ([leaf, ..sub-groups.., topGroup]).
    pub chains: Vec<String>,
    pub upload: u64,
    pub download: u64,
    pub start_time: Instant,
    pub domain: Option<String>,
    pub network: String,
    /// Originating process name for locally-generated flows (cgroup cookie
    /// attribution); None for LAN-forwarded traffic.
    pub process: Option<String>,
    /// /proc/<pid>/exe at registration time; None when the pid is unknown
    /// or the process already exited.
    pub process_path: Option<String>,
}

/// Live per-connection entry, updated concurrently from the relay task.
pub struct ConnectionEntry {
    pub id: uuid::Uuid,
    pub owner_uid: AtomicU32,
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub proxy: String,
    #[cfg(feature = "native-api")]
    pub routed_outbound: Option<String>,
    #[cfg(feature = "native-api")]
    pub native_flow_id: Option<String>,
    /// Generation and evaluation-order slot of the userspace rule that actually ran.
    #[cfg(feature = "native-api")]
    pub rule_traffic: Option<(u64, u32)>,
    pub rule: String,
    pub rule_payload: String,
    pub chains: Vec<String>,
    /// Byte counters are shared with the relay task, which increments them
    /// as data flows so `/connections` shows live (not close-time) totals.
    pub upload: Arc<AtomicU64>,
    pub download: Arc<AtomicU64>,
    pub start_time: Instant,
    pub started_at: SystemTime,
    pub domain: Option<String>,
    pub network: &'static str,
    /// Originating process name for locally-generated flows (cgroup cookie
    /// attribution); None for LAN-forwarded traffic.
    pub process: Option<String>,
    /// /proc/<pid>/exe resolved at registration; None when the pid is
    /// unknown or the process already exited.
    pub process_path: Option<String>,
}

impl ConnectionEntry {
    #[cfg(feature = "native-api")]
    fn rule_slot(&self, generation: u64) -> Option<usize> {
        self.rule_traffic
            .and_then(|(owner, index)| (owner == generation).then_some(index as usize))
    }

    pub fn owner_uid(&self) -> Option<u32> {
        let uid = self.owner_uid.load(Ordering::Acquire);
        (uid != NO_UID).then_some(uid)
    }

    /// Create a read-only snapshot of the current entry state.
    pub fn snapshot(&self) -> ConnectionSnapshot {
        ConnectionSnapshot {
            id: self.id.to_string(),
            owner_uid: self.owner_uid(),
            source: self.source.to_string(),
            destination: self.destination.to_string(),
            proxy: self.proxy.clone(),
            rule: self.rule.clone(),
            rule_payload: self.rule_payload.clone(),
            chains: self.chains.clone(),
            upload: self.upload.load(Ordering::Relaxed),
            download: self.download.load(Ordering::Relaxed),
            start_time: self.start_time,
            domain: self.domain.clone(),
            network: self.network.to_owned(),
            process: self.process.clone(),
            process_path: self.process_path.clone(),
        }
    }
}

#[cfg(feature = "native-api")]
#[derive(Default)]
struct RuleTrafficTable {
    generation: Option<u64>,
    closed: Vec<(AtomicU64, AtomicU64)>,
}

#[cfg(feature = "native-api")]
impl RuleTrafficTable {
    fn flush(&self, entry: &ConnectionEntry) {
        let Some(generation) = self.generation else {
            return;
        };
        let Some((up, down)) = entry
            .rule_slot(generation)
            .and_then(|slot| self.closed.get(slot))
        else {
            return;
        };
        for (total, live) in [(up, &entry.upload), (down, &entry.download)] {
            let bytes = live.load(Ordering::Relaxed);
            if bytes != 0 {
                let _ = total.try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                    Some(cur.saturating_add(bytes))
                });
            }
        }
    }
}

/// Concurrent-safe tracking of all active connections.
/// When nested: consumer_transition → rule_accounting → entries. Relay byte updates need none of these locks.
#[derive(Default)]
pub struct ConnectionTracker {
    entries: DashMap<uuid::Uuid, TrackedConnection>,
    consumers: AtomicU8,
    #[cfg(feature = "native-api")]
    consumer_transition: parking_lot::Mutex<usize>,
    #[cfg(not(feature = "native-api"))]
    consumer_transition: parking_lot::Mutex<()>,
    #[cfg(feature = "native-api")]
    rule_accounting: parking_lot::RwLock<RuleTrafficTable>,
    #[cfg(feature = "native-api")]
    has_rule_accounting: std::sync::atomic::AtomicBool,
}

const API_CONSUMER: u8 = 1;
const INTERRUPT_CONSUMER: u8 = 2;
#[cfg(feature = "native-api")]
const NATIVE_CONSUMER: u8 = 4;

impl ConnectionTracker {
    /// Create an empty tracker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Enable tracking for the Clash API.
    #[cfg(any(feature = "clash-api", test))]
    pub(crate) fn enable(&self) {
        let _transition = self.consumer_transition.lock();
        self.consumers.fetch_or(API_CONSUMER, Ordering::AcqRel);
    }

    /// Enable tracking for interrupting group selections.
    pub(crate) fn enable_for_interrupts(&self) {
        let _transition = self.consumer_transition.lock();
        self.consumers
            .fetch_or(INTERRUPT_CONSUMER, Ordering::AcqRel);
    }

    /// Stop API-only tracking after its server terminates.
    #[cfg(any(feature = "clash-api", test))]
    pub(crate) fn disable_api(&self) {
        let _transition = self.consumer_transition.lock();
        let previous = self.consumers.fetch_and(!API_CONSUMER, Ordering::AcqRel);
        if previous & !API_CONSUMER == 0 {
            self.clear_entries();
        }
    }

    pub(crate) fn is_enabled(&self) -> bool {
        self.consumers.load(Ordering::Acquire) != 0
    }

    pub(crate) fn needs_rule_details(&self) -> bool {
        self.consumers.load(Ordering::Acquire) & (API_CONSUMER | INTERRUPT_CONSUMER) != 0
    }

    #[cfg(feature = "native-api")]
    pub(crate) fn enable_native(&self) {
        let mut count = self.consumer_transition.lock();
        *count += 1;
        if *count == 1 {
            self.consumers.fetch_or(NATIVE_CONSUMER, Ordering::AcqRel);
        }
    }

    #[cfg(feature = "native-api")]
    pub(crate) fn disable_native(&self) {
        let mut count = self.consumer_transition.lock();
        if *count == 0 {
            return;
        }
        *count -= 1;
        if *count != 0 {
            return;
        }
        let previous = self.consumers.fetch_and(!NATIVE_CONSUMER, Ordering::AcqRel);
        if previous & !NATIVE_CONSUMER == 0 {
            self.clear_entries();
        }
    }

    #[cfg(feature = "native-api")]
    pub(crate) fn native_enabled(&self) -> bool {
        self.consumers.load(Ordering::Acquire) & NATIVE_CONSUMER != 0
    }

    /// The visitor must not re-enter the tracker or acquire control-plane locks.
    #[cfg(feature = "native-api")]
    pub(crate) fn visit(&self, mut visitor: impl FnMut(&ConnectionEntry)) {
        for entry in &self.entries {
            visitor(&entry.value().entry);
        }
    }

    /// Register a new connection and return its unique ID (UUID v4).
    pub fn register(&self, entry: ConnectionEntry) -> uuid::Uuid {
        self.insert(entry, None)
    }

    pub(crate) fn register_owned(
        &self,
        entry: ConnectionEntry,
        owner: ConnectionOwner,
    ) -> uuid::Uuid {
        self.insert(entry, Some(Arc::new(owner)))
    }

    fn insert(&self, entry: ConnectionEntry, owner: Option<Arc<ConnectionOwner>>) -> uuid::Uuid {
        let id = entry.id;
        let _previous = self.entries.insert(id, TrackedConnection { entry, owner });
        #[cfg(feature = "native-api")]
        if let Some(previous) = _previous {
            self.rule_accounting.read().flush(&previous.entry);
        }
        id
    }

    pub(crate) fn snapshot_close(
        &self,
        network: Option<&str>,
        source: Option<IpAddr>,
        maximum: usize,
    ) -> Result<Vec<SelectedConnection>, ()> {
        let source = source.map(normalize_ip);
        let mut selected = Vec::new();
        for tracked in &self.entries {
            let entry = &tracked.entry;
            if network.is_some_and(|network| entry.network != network)
                || source.is_some_and(|source| normalize_ip(entry.source.ip()) != source)
            {
                continue;
            }
            if selected.len() == maximum {
                return Err(());
            }
            selected.push(SelectedConnection {
                id: entry.id,
                owner: tracked.owner.clone(),
            });
        }
        Ok(selected)
    }

    /// Closes every connection `snapshot_close` selects and tallies the outcomes.
    pub(crate) async fn close_matching(
        &self,
        network: Option<&str>,
        source: Option<IpAddr>,
        maximum: usize,
    ) -> Result<CloseSummary, ()> {
        use futures::StreamExt;
        // All claims precede the first wait; caller cancellation cannot abandon a suffix.
        let mut pending: futures::stream::FuturesUnordered<_> = self
            .snapshot_close(network, source, maximum)?
            .into_iter()
            .map(|selected| self.start_close(selected).wait())
            .collect();
        let mut summary = CloseSummary::default();
        while let Some(outcome) = pending.next().await {
            match outcome {
                CloseOutcome::Closed => summary.closed += 1,
                CloseOutcome::NotClosable => summary.skipped += 1,
                CloseOutcome::Gone => {}
                CloseOutcome::Failed => summary.failed = true,
            }
        }
        Ok(summary)
    }

    pub(crate) fn snapshot_group(
        &self,
        group: &str,
        network: Option<&str>,
    ) -> Vec<SelectedConnection> {
        self.entries
            .iter()
            .filter_map(|tracked| {
                let owner = tracked.owner.as_ref()?;
                (network.is_none_or(|network| tracked.entry.network == network)
                    && owner.groups.iter().any(|id| id == group))
                .then(|| SelectedConnection {
                    id: tracked.entry.id,
                    owner: Some(Arc::clone(owner)),
                })
            })
            .collect()
    }

    #[cfg(any(test, feature = "native-api", feature = "clash-api"))]
    pub(crate) async fn close_id(&self, id: &str) -> CloseOutcome {
        let Ok(key) = uuid::Uuid::parse_str(id) else {
            return CloseOutcome::Gone;
        };
        if key
            .as_hyphenated()
            .encode_lower(&mut uuid::Uuid::encode_buffer())
            != id
        {
            return CloseOutcome::Gone;
        }
        let selected = self.entries.get(&key).map(|tracked| SelectedConnection {
            id: key,
            owner: tracked.owner.clone(),
        });
        match selected {
            Some(selected) => self.close_selected(selected).await,
            None => CloseOutcome::Gone,
        }
    }

    #[cfg(any(test, feature = "native-api", feature = "clash-api"))]
    pub(crate) async fn close_selected(&self, selected: SelectedConnection) -> CloseOutcome {
        self.start_close(selected).wait().await
    }

    pub(crate) fn start_close(&self, selected: SelectedConnection) -> CloseRequest {
        let claimed = {
            let Some(tracked) = self.entries.get(&selected.id) else {
                return CloseRequest::Immediate(CloseOutcome::Gone);
            };
            match (&tracked.owner, &selected.owner) {
                (None, None) => return CloseRequest::Immediate(CloseOutcome::NotClosable),
                (Some(current), Some(selected)) if Arc::ptr_eq(current, selected) => {
                    if !current.signal.claim() {
                        return CloseRequest::Pending(Arc::clone(&current.signal));
                    }
                    true
                }
                _ => false,
            }
        };
        if !claimed {
            return CloseRequest::Immediate(CloseOutcome::Gone);
        }
        let owner = selected.owner.expect("claimed transport owner");
        if let CloseAction::Udp {
            pool,
            scope,
            packet_lineage,
            client,
            destination,
            token,
            generation,
        } = &owner.action
        {
            let Some(pool) = pool.upgrade() else {
                owner.signal.finish(false);
                return CloseRequest::Pending(Arc::clone(&owner.signal));
            };
            if !pool.close_exact(
                *scope,
                *client,
                *destination,
                *token,
                *generation,
                *packet_lineage,
            ) {
                owner.signal.finish(false);
            }
        }
        CloseRequest::Pending(Arc::clone(&owner.signal))
    }

    /// Add upload/download bytes to an existing connection.
    ///
    /// If the connection is no longer in the map, the update is silently
    /// dropped (the relay task may have raced with a close).
    pub fn update_bytes(&self, id: &uuid::Uuid, upload_delta: u64, download_delta: u64) {
        if let Some(entry) = self.entries.get(id) {
            entry
                .entry
                .upload
                .fetch_add(upload_delta, Ordering::Relaxed);
            entry
                .entry
                .download
                .fetch_add(download_delta, Ordering::Relaxed);
        }
    }

    pub fn update_owner_uid(&self, id: &uuid::Uuid, uid: u32) {
        if uid != NO_UID
            && let Some(tracked) = self.entries.get(id)
        {
            tracked.entry.owner_uid.store(uid, Ordering::Release);
        }
    }

    /// Attach process metadata after registration. A missing entry means the
    /// flow closed before the blocking `/proc` lookup completed.
    pub fn update_process_path(&self, id: &uuid::Uuid, process_path: String) {
        if let Some(mut entry) = self.entries.get_mut(id) {
            entry.entry.process_path = Some(process_path);
        }
    }

    #[cfg(feature = "native-api")]
    pub(crate) fn reset_rule_traffic(&self, generation: u64, slot_count: usize) {
        let closed = (0..slot_count).map(|_| Default::default()).collect();
        let mut table = self.rule_accounting.write();
        self.has_rule_accounting.store(true, Ordering::Release);
        *table = RuleTrafficTable {
            generation: Some(generation),
            closed,
        };
    }

    #[cfg(feature = "native-api")]
    pub(crate) fn rule_traffic_snapshot(
        &self,
        generation: u64,
        slot_count: usize,
        deadline: Instant,
    ) -> Option<Vec<(u64, u64)>> {
        // A connection is either live or flushed, never both. Live counters are sampled independently.
        let table = self.rule_accounting.try_write_until(deadline)?;
        if Instant::now() >= deadline {
            return None;
        }
        let mut totals = vec![(0u64, 0u64); slot_count];
        match table.generation {
            None => {}
            Some(current) if current != generation => return None,
            Some(_) => {
                let length = slot_count.min(table.closed.len());
                let slots = &mut totals[..length];
                for (index, (slot, (up, down))) in slots.iter_mut().zip(&table.closed).enumerate() {
                    if index.is_multiple_of(256) && Instant::now() >= deadline {
                        return None;
                    }
                    *slot = (up.load(Ordering::Relaxed), down.load(Ordering::Relaxed));
                }
                for (index, tracked) in self.entries.iter().enumerate() {
                    if index.is_multiple_of(256) && Instant::now() >= deadline {
                        return None;
                    }
                    let entry = &tracked.entry;
                    if let Some((up, down)) =
                        entry.rule_slot(generation).and_then(|i| slots.get_mut(i))
                    {
                        *up = up.saturating_add(entry.upload.load(Ordering::Relaxed));
                        *down = down.saturating_add(entry.download.load(Ordering::Relaxed));
                    }
                }
            }
        }
        (Instant::now() < deadline).then_some(totals)
    }

    #[cfg(any(feature = "native-api", feature = "clash-api", test))]
    fn clear_entries(&self) {
        #[cfg(feature = "native-api")]
        {
            let table = self.rule_accounting.write();
            self.entries.retain(|_, tracked| {
                table.flush(&tracked.entry);
                false
            });
        }
        #[cfg(not(feature = "native-api"))]
        self.entries.clear();
    }

    /// Remove a connection from the tracker.
    pub fn remove(&self, id: &uuid::Uuid) {
        #[cfg(feature = "native-api")]
        {
            let active = || self.has_rule_accounting.load(Ordering::Acquire);
            if !active() && (self.entries.remove_if(id, |_, _| !active()).is_some() || !active()) {
                return;
            }
            let table = self.rule_accounting.read();
            if let Some((_, removed)) = self.entries.remove(id) {
                table.flush(&removed.entry);
            }
        }
        #[cfg(not(feature = "native-api"))]
        self.entries.remove(id);
    }

    /// Return a point-in-time snapshot of all active connections.
    pub fn snapshot(&self) -> Vec<ConnectionSnapshot> {
        self.entries
            .iter()
            .map(|ref_multi| ref_multi.value().entry.snapshot())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interrupt_consumer_survives_api_shutdown() {
        let tracker = ConnectionTracker::new();
        tracker.enable();
        tracker.enable_for_interrupts();
        tracker.disable_api();
        assert!(tracker.is_enabled());
    }

    #[cfg(feature = "native-api")]
    #[test]
    fn native_consumer_preserves_other_observers() {
        let tracker = ConnectionTracker::new();
        tracker.enable_native();
        assert!(!tracker.needs_rule_details());
        tracker.enable();
        tracker.disable_native();
        assert!(tracker.is_enabled());
        assert!(tracker.needs_rule_details());
        tracker.enable_native();
        tracker.disable_api();
        assert!(tracker.native_enabled());
        assert!(!tracker.needs_rule_details());
        tracker.enable_for_interrupts();
        tracker.disable_native();
        assert!(tracker.needs_rule_details());
    }

    #[cfg(feature = "native-api")]
    fn entry(id: &str) -> ConnectionEntry {
        ConnectionEntry {
            id: id.parse().unwrap(),
            owner_uid: NO_UID.into(),
            source: "127.0.0.1:1".parse().unwrap(),
            destination: "127.0.0.1:2".parse().unwrap(),
            proxy: "direct".into(),
            routed_outbound: Some("direct".into()),
            native_flow_id: None,
            rule_traffic: None,
            rule: String::new(),
            rule_payload: String::new(),
            chains: Vec::new(),
            upload: Arc::new(AtomicU64::new(0)),
            download: Arc::new(AtomicU64::new(0)),
            start_time: Instant::now(),
            started_at: SystemTime::now(),
            domain: None,
            network: "tcp",
            process: None,
            process_path: None,
        }
    }

    #[cfg(feature = "native-api")]
    #[test]
    fn concurrent_rule_closes_preserve_each_slot_and_saturate() {
        let tracker = ConnectionTracker::new();
        tracker.reset_rule_traffic(7, 2);
        let register = |id: u128, tag, up: u64, down: u64| {
            let mut row = entry(&uuid::Uuid::from_u128(id).to_string());
            row.rule_traffic = tag;
            row.upload = Arc::new(up.into());
            row.download = Arc::new(down.into());
            tracker.register(row)
        };
        let ids: Vec<_> = (0..64)
            .map(|n| register(n, Some((7, (n % 2) as u32)), n as u64 + 1, 1))
            .collect();
        assert!(
            tracker
                .rule_traffic_snapshot(7, 2, Instant::now())
                .is_none()
        );
        let snapshot = |generation| {
            tracker
                .rule_traffic_snapshot(
                    generation,
                    2,
                    Instant::now() + std::time::Duration::from_secs(5),
                )
                .unwrap()
        };
        let expected = [(1024, 32), (1056, 32)];
        let gate = std::sync::Barrier::new(3);
        std::thread::scope(|scope| {
            for chunk in ids.chunks(32) {
                let (gate, tracker) = (&gate, &tracker);
                scope.spawn(move || {
                    gate.wait();
                    for id in chunk {
                        tracker.remove(id);
                        tracker.remove(id);
                    }
                });
            }
            gate.wait();
            for _ in 0..32 {
                assert_eq!(snapshot(7), expected);
            }
        });
        assert_eq!(snapshot(7), expected);
        for (n, tag) in [None, Some((6, 0)), Some((7, u32::MAX))]
            .into_iter()
            .enumerate()
        {
            let id = register(n as u128, tag, 100, 400);
            assert_eq!(snapshot(7), expected);
            tracker.remove(&id);
        }
        let id = register(0, Some((7, 0)), u64::MAX, u64::MAX);
        let saturated = [(u64::MAX, u64::MAX), expected[1]];
        assert_eq!(snapshot(7), saturated);
        tracker.remove(&id);
        assert_eq!(snapshot(7), saturated);
        assert_eq!(
            ConnectionTracker::new()
                .rule_traffic_snapshot(1, 2, Instant::now() + std::time::Duration::from_secs(5),)
                .unwrap(),
            [(0, 0); 2]
        );
        assert!(
            tracker
                .rule_traffic_snapshot(8, 2, Instant::now() + std::time::Duration::from_secs(5),)
                .is_none(),
            "mismatched generation after initialization must refuse to fabricate zeros"
        );
    }

    #[cfg(feature = "native-api")]
    #[test]
    fn native_enable_cannot_overtake_last_consumer_clear() {
        let tracker = Arc::new(ConnectionTracker::new());
        tracker.enable();
        tracker.register(entry("00000000-0000-0000-0000-000000000004"));
        let old = tracker
            .entries
            .get(&uuid::uuid!("00000000-0000-0000-0000-000000000004"))
            .unwrap();
        let disabling = Arc::clone(&tracker);
        let disabled = std::thread::spawn(move || disabling.disable_api());
        let deadline = Instant::now() + std::time::Duration::from_secs(2);
        while tracker.is_enabled() {
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
        assert!(tracker.consumer_transition.try_lock().is_none());
        let enabling = Arc::clone(&tracker);
        let enabled = std::thread::spawn(move || {
            enabling.enable_native();
            enabling.register(entry("00000000-0000-0000-0000-000000000006"));
        });
        drop(old);
        disabled.join().unwrap();
        enabled.join().unwrap();
        assert!(tracker.native_enabled());
        assert_eq!(
            tracker
                .snapshot()
                .iter()
                .map(|entry| entry.id.as_str())
                .collect::<Vec<_>>(),
            ["00000000-0000-0000-0000-000000000006"]
        );
    }
}
