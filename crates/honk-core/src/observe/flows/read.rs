//! Bounded queries over recorded source evidence.

use super::*;
use serde::Serialize;
use serde_json::{Value, json};

pub(super) const MAX_SNAPSHOTS: usize = 8;

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Filters {
    network: String,
    state: String,
    connection_id: Option<String>,
    full: bool,
    limit: usize,
}

pub(super) struct PageData {
    token: String,
    filters: Filters,
    rows: Vec<SnapshotRow>,
    observed_at: String,
    dropped: String,
}

pub(crate) struct FlowPage {
    pub instance_id: String,
    pub observed_at: String,
    pub recording: bool,
    pub dropped_records: String,
    pub flows: Vec<SnapshotRow>,
    pub next_cursor: Option<String>,
}

pub(crate) struct FlowDetail {
    pub summary: Summary,
    pub input: Input,
    pub missing: Vec<&'static str>,
    pub steps: Vec<Step>,
}

impl From<FlowPage> for Value {
    fn from(p: FlowPage) -> Self {
        let userspace = if p.recording { "partial" } else { "none" };
        json!({"instance_id":p.instance_id,"observed_at":p.observed_at,"dropped_records":p.dropped_records,
            "coverage":{"userspace_tcp":userspace,"userspace_udp":userspace,"kernel_direct":"none","kernel_block":"none","dns_intercept":userspace,"kernel_bypass":"none"},
            "flows":p.flows,"next_cursor":p.next_cursor})
    }
}

impl From<FlowDetail> for Value {
    fn from(d: FlowDetail) -> Self {
        let mut row = json!(d.summary);
        row["input"] = json!(d.input);
        row["trace"] = json!({"status":d.summary.trace_status,"missing":d.missing,"steps":d.steps});
        row
    }
}

impl Store {
    fn new(recording: bool) -> Self {
        Self {
            recording,
            max_records: MAX_RECORDS,
            retention: TERMINAL_TTL,
            earliest_ended: None,
            records: slots::RecordSlots::default(),
            snapshots: Vec::new(),
            tombstones: VecDeque::new(),
            record_bytes: 0,
            snapshot_bytes: 0,
            dropped: 0,
            evicted_gap_at: None,
        }
    }
}

impl FlowStore {
    pub(crate) fn new(instance_id: String, events: Arc<dyn Events>) -> Self {
        let trace = Arc::new(TraceMask((TraceMask::FLOWS | TraceMask::EVENTS).into()));
        Self {
            instance_id,
            events,
            trace,
            inner: Mutex::new(Store::new(true)),
        }
    }

    pub(crate) fn set_recording(&self, enabled: bool) {
        let mut store = self.inner.lock();
        if store.recording == enabled {
            return;
        }
        *store = Store {
            max_records: store.max_records,
            retention: store.retention,
            ..Store::new(enabled)
        };
        self.trace.set(TraceMask::FLOWS, enabled);
        self.gap(&store, "recording_changed");
    }

    pub(crate) fn set_limits(&self, max_records: usize, retention_seconds: u64) {
        let mut store = self.inner.lock();
        if max_records < store.max_records
            || Duration::from_secs(retention_seconds) < store.retention
        {
            store.snapshots.clear();
            store.snapshot_bytes = 0;
        }
        store.max_records = max_records;
        store.retention = Duration::from_secs(retention_seconds);
        let now = Instant::now();
        self.prune(&mut store, now);
        self.enforce_limit(&mut store, now);
        store.records.shrink_to_fit();
        store.snapshots.shrink_to_fit();
    }

    pub(crate) fn maintain(&self, now: Instant) {
        if !self.recording() {
            return;
        }
        self.prune(&mut self.inner.lock(), now);
    }

    pub(crate) fn with_summary<T>(
        &self,
        flow_id: &Uuid,
        project: impl FnOnce(&Summary) -> T,
    ) -> Option<T> {
        let mut store = self.inner.lock();
        self.prune(&mut store, Instant::now());
        store
            .records
            .get(flow_id)
            .map(|record| project(&record.summary))
    }

    pub(crate) fn page(
        &self,
        filters: Filters,
        cursor: Option<&str>,
    ) -> Result<FlowPage, PageRefusal> {
        let mut store = self.inner.lock();
        self.prune(&mut store, Instant::now());
        let recording = store.recording;
        if let Some(cursor) = cursor {
            let (token, offset) = cursor.rsplit_once('.').ok_or(PageRefusal::Expired)?;
            let offset = offset.parse::<usize>().map_err(|_| PageRefusal::Expired)?;
            let snapshot = store
                .snapshots
                .iter_mut()
                .find(|snapshot| snapshot.page.token == token)
                .ok_or(PageRefusal::Expired)?;
            if offset == 0
                || offset >= snapshot.page.rows.len()
                || offset % snapshot.page.filters.limit != 0
            {
                return Err(PageRefusal::Expired);
            }
            if snapshot.page.filters != filters {
                return Err(PageRefusal::Mismatch);
            }
            return Ok(self.snapshot_page(snapshot, offset, recording));
        }
        let count = store
            .records
            .iter()
            .filter(|record| filters.matches(record))
            .count();
        // Only a walk that continues past this page keeps a snapshot; a result
        // that fits in one page is answered from the records and costs no budget.
        let retained = count > filters.limit;
        let mut snapshot = Snapshot {
            page: PageData {
                token: Uuid::new_v4().to_string(),
                filters,
                rows: Vec::with_capacity(count),
                observed_at: timestamp(SystemTime::now()),
                dropped: store.dropped.to_string(),
            },
            created: Instant::now(),
            bytes: size_of::<Snapshot>() + count * size_of::<SnapshotRow>() + 8192,
        };
        for record in store
            .records
            .iter()
            .rev()
            .filter(|record| snapshot.page.filters.matches(record))
        {
            let row = SnapshotRow {
                summary: record.summary.clone(),
                input: snapshot.page.filters.full.then(|| record.input.clone()),
            };
            snapshot.bytes += row.heap_bytes();
            if retained && snapshot.bytes > SNAPSHOT_BYTES {
                return Err(PageRefusal::Busy);
            }
            snapshot.page.rows.push(row);
        }
        if retained {
            // Older snapshots make room before a new walk is refused: a reader
            // still on one of those cursors gets `snapshot_expired` and starts
            // over, which the ttl would have given it thirty seconds later.
            while !store.snapshots.is_empty()
                && (store.snapshots.len() == MAX_SNAPSHOTS
                    || store.snapshot_bytes + snapshot.bytes > SNAPSHOT_BYTES)
            {
                store.snapshot_bytes -= store.snapshots.remove(0).bytes;
            }
        }
        let page = self.snapshot_page(&mut snapshot, 0, recording);
        if retained {
            store.snapshot_bytes += snapshot.bytes;
            store.snapshots.push(snapshot);
        }
        Ok(page)
    }

    fn snapshot_page(&self, snapshot: &mut Snapshot, offset: usize, recording: bool) -> FlowPage {
        let end = (offset + snapshot.page.filters.limit).min(snapshot.page.rows.len());
        FlowPage {
            instance_id: self.instance_id.clone(),
            observed_at: snapshot.page.observed_at.clone(),
            recording,
            dropped_records: snapshot.page.dropped.clone(),
            next_cursor: (end < snapshot.page.rows.len())
                .then(|| format!("{}.{}", snapshot.page.token, end)),
            flows: if snapshot.page.rows.len() <= snapshot.page.filters.limit {
                std::mem::take(&mut snapshot.page.rows)
            } else {
                snapshot.page.rows[offset..end].to_vec()
            },
        }
    }

    pub(crate) fn get(&self, flow_id: &str) -> Result<FlowDetail, FlowMissing> {
        let mut store = self.inner.lock();
        self.prune(&mut store, Instant::now());
        if let Some(record) = store.records.lookup(flow_id) {
            return Ok(record.into());
        }
        let expired = store.tombstones.iter().any(|(id, _)| id == flow_id);
        Err(if expired {
            FlowMissing::Expired
        } else {
            FlowMissing::NotFound
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PageRefusal {
    /// The cursor is unknown, expired or past its snapshot.
    Expired,
    /// The cursor belongs to a walk under other filters or page size.
    Mismatch,
    Busy,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FlowMissing {
    Expired,
    NotFound,
}

impl From<&Record> for FlowDetail {
    fn from(r: &Record) -> Self {
        Self {
            summary: r.summary.clone(),
            input: r.input.clone(),
            steps: r.steps.clone(),
            missing: [
                (
                    r.missing & Missing::NotInstrumented as u8 != 0,
                    "not_instrumented",
                ),
                (r.missing & Missing::StartedLate as u8 != 0, "started_late"),
                (r.overflow, "buffer_overflow"),
                (r.redacted, "redacted"),
            ]
            .into_iter()
            .filter_map(|(present, why)| present.then_some(why))
            .collect(),
        }
    }
}

impl Filters {
    pub(crate) fn new(
        network: String,
        state: String,
        connection_id: Option<String>,
        full: bool,
        limit: usize,
    ) -> Self {
        Self {
            network,
            state,
            connection_id,
            full,
            limit,
        }
    }

    fn matches(&self, record: &Record) -> bool {
        (self.network == "all" || record.summary.network.as_str() == self.network)
            && (self.state == "all" || record.summary.state.as_str() == self.state)
            && self
                .connection_id
                .as_ref()
                .is_none_or(|id| record.summary.connection_id.is_some() && record.id() == id)
    }
}

impl slots::RecordSlots {
    pub(super) fn shrink_to_fit(&mut self) {
        while self.slots.last().is_some_and(Option::is_none) {
            self.slots.pop();
        }
        self.free.retain(|&slot| slot < self.slots.len());
        self.free.shrink_to_fit();
        self.order.shrink_to_fit();
        self.slots.shrink_to_fit();
        if self.by_id.len() < self.peak_capacity / 2 {
            let before = self.by_id.capacity();
            self.by_id.shrink_to_fit();
            let after = self.by_id.capacity();
            if after != before || self.by_id.is_empty() {
                self.peak_capacity = after;
            }
        }
    }

    fn lookup(&self, id: &str) -> Option<&Record> {
        self.get(&Uuid::parse_str(id).ok()?)
            .filter(|record| record.id() == id)
    }
}

#[derive(Clone, Serialize)]
pub(crate) struct SnapshotRow {
    #[serde(flatten)]
    pub summary: Summary,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input: Option<Input>,
}

impl SnapshotRow {
    fn heap_bytes(&self) -> usize {
        self.summary.heap_bytes() + self.input.as_ref().map_or(0, Input::heap_bytes)
    }
}
