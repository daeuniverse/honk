//! Process-local userspace evidence. Reads never consult routing or current groups.

use std::{
    collections::VecDeque,
    mem::size_of,
    net::SocketAddr,
    sync::{Arc, Weak, atomic::AtomicBool},
    time::{Duration, Instant, SystemTime},
};

use parking_lot::Mutex;
use uuid::Uuid;

use super::{Events, TraceMask, timestamp};

pub(crate) mod dns;
pub(crate) mod kernel;
pub(crate) mod producer;
#[cfg(any(test, feature = "native-api"))]
pub(crate) mod read;
pub(crate) mod record;
mod slots;
use honk_outbound::runtime::flow_observation::{GapReason, TransportStatus};
use record::{Input, InputValues, Step, StepData, Summary};

use super::vocab::{ConnectionState, Network, Plane, RuleSource};

pub(crate) const MAX_RECORDS: usize = 1024;
const MAX_REVISION: u64 = (1 << 53) - 1;
pub(crate) const MAX_STEPS: usize = 64;
pub(crate) const MAX_RULE_VALUES: usize = 256;
const _: () = assert!(MAX_STEPS <= u64::BITS as usize);
const MAX_BYTES: usize = 8 * 1024 * 1024;
/// Listings keep this much of the budget for their snapshots, so a ring that
/// has grown to its own limit still leaves room to page through it.
const SNAPSHOT_BYTES: usize = 2 * 1024 * 1024;
pub(crate) const TERMINAL_TTL: Duration = Duration::from_secs(300);
pub(crate) const SNAPSHOT_TTL: Duration = Duration::from_secs(30);
/// Records leave the ring one at a time as flows end, newer ones need the room
/// or a revision runs out, so a `flow.gap` per departure would shadow every
/// flow under load. Departures are reported at most once per interval, with
/// the cumulative `dropped_records`; the count itself never skips.
const EVICTED_GAP_INTERVAL: Duration = Duration::from_secs(10);
const MAX_TEXT: usize = 512;
const MAX_STEP_BYTES: usize = 64 * 1024;
// Kernel dictionaries and snapshots share the recorder's fixed userspace budget.
const OWNER_BYTES: usize = 256 * 1024 + kernel::MAX_RETAINED_BYTES;

pub(crate) struct FlowStore {
    instance_id: String,
    events: Arc<dyn Events>,
    pub(crate) trace: Arc<TraceMask>,
    inner: Mutex<Store>,
}

struct Store {
    recording: bool,
    max_records: usize,
    retention: Duration,
    earliest_ended: Option<Instant>,
    records: slots::RecordSlots,
    snapshots: Vec<Snapshot>,
    tombstones: VecDeque<(String, Instant)>,
    record_bytes: usize,
    snapshot_bytes: usize,
    dropped: u64,
    evicted_gap_at: Option<Instant>,
}

struct Record {
    summary: Summary,
    input: Input,
    steps: Vec<Step>,
    step_bytes: usize,
    open_operations: u64,
    started: Instant,
    ended: Option<Instant>,
    redacted: bool,
    overflow: bool,
    missing: u8,
    reply_observed: bool,
    selected_attempt: Option<String>,
    mode_recorded: bool,
    bytes: usize,
}

/// The `trace.missing` reasons kept as bits of `Record::missing`, in wire order.
#[derive(Clone, Copy)]
enum Missing {
    NotInstrumented = 1,
    StartedLate = 2,
}

struct Snapshot {
    #[cfg(any(test, feature = "native-api"))]
    page: read::PageData,
    created: Instant,
    bytes: usize,
}

pub(crate) struct FlowGuard {
    store: Weak<FlowStore>,
    pub(crate) key: Uuid,
    #[cfg(test)]
    id: String,
    replied: AtomicBool,
    sent: AtomicBool,
}

impl Store {
    fn retained_record_bytes(&self) -> usize {
        self.record_bytes + self.records.overhead()
    }

    /// Everything the owner holds; the records' own share is bounded in
    /// `enforce_limit`, the listings' in `page`.
    #[cfg(test)]
    fn bytes(&self) -> usize {
        OWNER_BYTES + self.retained_record_bytes() + self.snapshot_bytes
    }
}

impl FlowStore {
    pub(crate) fn recording(&self) -> bool {
        self.trace.active(TraceMask::FLOWS)
    }

    pub(crate) fn begin(
        self: &Arc<Self>,
        network: Network,
        src: SocketAddr,
        dst: SocketAddr,
    ) -> Option<FlowGuard> {
        if !self.recording() {
            return None;
        }
        let mut store = self.inner.lock();
        if !store.recording {
            return None;
        }
        let now = Instant::now();
        let key = Uuid::new_v4();
        let mut record = Record {
            summary: Summary {
                id: key.to_string(),
                instance_id: self.instance_id.clone(),
                revision: 1,
                network,
                state: ConnectionState::Observed,
                pname: None,
                connection_id: None,
                outbound: None,
                chain: Vec::new(),
                chain_source: "unknown",
                rule_id: None,
                rule_generation_id: None,
                rule_expression: None,
                rule_source: RuleSource::Unknown,
                ingress: (),
                domain_source: None,
                observed_by: "userspace",
                started_at: timestamp(SystemTime::now()),
                ended_at: None,
                trace_status: "complete",
            },
            input: Input {
                src,
                dst,
                domain: None,
                domain_source: None,
                pid: None,
                uid: None,
                process_path: (),
                src_mac: None,
                ingress: (),
                domain_rule_ids: (),
                dscp: None,
                mark: None,
            },
            steps: Vec::new(),
            step_bytes: 0,
            open_operations: 0,
            started: now,
            ended: None,
            redacted: false,
            overflow: false,
            missing: 0,
            reply_observed: false,
            selected_attempt: None,
            mode_recorded: false,
            bytes: 0,
        };
        record.push_step(
            None,
            StepData::Input {
                values: InputValues {
                    input: record.input.clone(),
                    pname: None,
                },
                source: "socket",
            },
        );
        record.bytes = record.retained_bytes();
        store.record_bytes += record.bytes;
        self.updated(&record);
        store.records.insert(key, record);
        self.enforce_limit(&mut store, now);
        Some(FlowGuard {
            store: Arc::downgrade(self),
            key,
            #[cfg(test)]
            id: key.to_string(),
            replied: AtomicBool::new(false),
            sent: AtomicBool::new(false),
        })
    }

    pub(crate) fn set_uid(&self, id: &Uuid, uid: u32) {
        if uid != crate::connection_tracker::NO_UID {
            self.mutate(id, |record| record.input.uid.replace(uid) != Some(uid));
        }
    }

    /// Expiry stays with the sampler tick; the connection path only pays for
    /// its own record.
    fn mutate(&self, id: &Uuid, change: impl FnOnce(&mut Record) -> bool) -> bool {
        let mut store = self.inner.lock();
        let now = Instant::now();
        let Some(record) = store.records.get_mut(id) else {
            return false;
        };
        if record.ended.is_some() {
            return false;
        }
        let old_bytes = record.bytes;
        if !change(record) {
            return false;
        }
        let revision = record.summary.revision;
        if revision == MAX_REVISION {
            let index = store.records.position(id).expect("retained record");
            self.evict(&mut store, index, now, "buffer_overflow");
            return false;
        }
        record.summary.trace_status = record.trace_status();
        record.summary.revision += 1;
        record.bytes = record.retained_bytes();
        let new_bytes = record.bytes;
        let ended = record.ended;
        self.updated(record);
        store.record_bytes = store.record_bytes - old_bytes + new_bytes;
        if let Some(ended) = ended {
            store.earliest_ended = Some(
                store
                    .earliest_ended
                    .map_or(ended, |earliest| earliest.min(ended)),
            );
        }
        if self.enforce_limit(&mut store, now) {
            store.records.get(id).is_some()
        } else {
            true
        }
    }

    pub(crate) fn record_step(&self, id: &Uuid, generation: Option<u64>, data: StepData) -> bool {
        self.record_with(id, generation, |_| Some(data))
    }

    #[cfg(packet_datapath)]
    fn record_step_at(&self, id: &Uuid, data: StepData, at: (Instant, SystemTime)) -> bool {
        self.record_with_at(id, None, Some(at), |_| Some(data))
    }

    fn record_with(
        &self,
        id: &Uuid,
        generation: Option<u64>,
        build: impl FnOnce(&Record) -> Option<StepData>,
    ) -> bool {
        self.record_with_at(id, generation, None, build)
    }

    fn record_with_at(
        &self,
        id: &Uuid,
        generation: Option<u64>,
        at: Option<(Instant, SystemTime)>,
        build: impl FnOnce(&Record) -> Option<StepData>,
    ) -> bool {
        let mut accepted = false;
        let retained = self.mutate(id, |record| {
            if record.steps.len() == MAX_STEPS {
                return record.mark_gap(GapReason::BufferOverflow);
            }
            let Some(mut data) = build(record) else {
                return false;
            };
            let mut redacted = false;
            let mut overflow = false;
            if !data.sanitize(&mut redacted, &mut overflow) {
                return record.mark_gap(if overflow {
                    GapReason::BufferOverflow
                } else {
                    GapReason::Redacted
                });
            }
            if size_of::<StepData>() + data.heap_bytes() > MAX_STEP_BYTES {
                return record.mark_gap(GapReason::BufferOverflow);
            }
            let changed = (redacted && !record.redacted) || (overflow && !record.overflow);
            record.redacted |= redacted;
            record.overflow |= overflow;
            let previous_count = record.steps.len();
            let pushed = record.push_step_at(
                generation.map(|generation| format!("{}:{generation}", self.instance_id)),
                data,
                at,
            );
            accepted = record.steps.len() != previous_count;
            pushed || changed
        });
        accepted && retained
    }

    pub(crate) fn mark_gap(&self, id: &Uuid, reason: GapReason) {
        self.mutate(id, |record| record.mark_gap(reason));
    }

    fn updated(&self, record: &Record) {
        self.events
            .flow_updated(record.id(), record.summary.revision);
    }

    /// Gaps are unscoped: they report lost continuity or records the store no
    /// longer holds. A record that truncated its own steps shows that through
    /// its `overflow` flag and `flow.updated` instead.
    fn gap(&self, store: &Store, reason: &'static str) {
        self.events.flow_gap(None, reason, store.dropped);
    }

    fn evict(&self, store: &mut Store, index: usize, now: Instant, reason: &'static str) {
        let record = store.records.remove(index);
        store.record_bytes -= record.bytes;
        store.dropped = store.dropped.saturating_add(1);
        if store
            .evicted_gap_at
            .is_none_or(|at| now.saturating_duration_since(at) >= EVICTED_GAP_INTERVAL)
        {
            store.evicted_gap_at = Some(now);
            self.gap(store, reason);
        }
        if store.tombstones.len() == MAX_RECORDS {
            store.tombstones.pop_front();
        }
        store.tombstones.push_back((record.id().to_owned(), now));
    }

    /// Expired records give way first, then ended ones, before a live one is
    /// evicted for room.
    /// Returns whether pruning or eviction may have changed record membership.
    fn enforce_limit(&self, store: &mut Store, now: Instant) -> bool {
        let over = |store: &Store| {
            store.records.len() > store.max_records
                || OWNER_BYTES + store.retained_record_bytes() > MAX_BYTES - SNAPSHOT_BYTES
        };
        if !over(store) {
            return false;
        }
        self.prune(store, now);
        while over(store) {
            if store.records.is_empty() {
                break;
            }
            let index = store
                .records
                .iter()
                .position(|record| record.ended.is_some())
                .unwrap_or(0);
            self.evict(store, index, now, "buffer_overflow");
        }
        true
    }

    fn prune(&self, store: &mut Store, now: Instant) {
        store
            .snapshots
            .retain(|snapshot| now.saturating_duration_since(snapshot.created) < SNAPSHOT_TTL);
        store.snapshot_bytes = store.snapshots.iter().map(|snapshot| snapshot.bytes).sum();
        while store
            .tombstones
            .front()
            .is_some_and(|(_, at)| now.saturating_duration_since(*at) >= TERMINAL_TTL)
        {
            store.tombstones.pop_front();
        }
        if store
            .earliest_ended
            .is_none_or(|ended| now.saturating_duration_since(ended) < store.retention)
        {
            return;
        }
        let mut earliest_ended: Option<Instant> = None;
        let mut index = 0;
        while index < store.records.len() {
            let Some(ended) = store.records.at(index).ended else {
                index += 1;
                continue;
            };
            if now.saturating_duration_since(ended) >= store.retention {
                self.evict(store, index, now, "evicted");
            } else {
                earliest_ended = Some(earliest_ended.map_or(ended, |earliest| earliest.min(ended)));
                index += 1;
            }
        }
        store.earliest_ended = earliest_ended;
    }
}

impl Record {
    fn id(&self) -> &str {
        &self.summary.id
    }

    fn retained_bytes(&self) -> usize {
        size_of::<Self>()
            + self.summary.heap_bytes()
            + self.selected_attempt.as_ref().map_or(0, String::capacity)
            + self.input.heap_bytes()
            + self.steps.capacity() * size_of::<Step>()
            + self.step_bytes
    }

    /// The generation of the latest traffic-route step that carries `rule_id`.
    pub(super) fn rule_generation(&self, rule_id: Option<&str>) -> Option<String> {
        let rule_id = rule_id?;
        self.steps
            .iter()
            .rev()
            .find(|step| {
                matches!(&step.data, StepData::Route { chain: "traffic", rule_id: Some(id), .. } if id == rule_id)
            })
            .and_then(|step| step.generation_id.clone())
    }

    fn push_step(&mut self, generation_id: Option<String>, data: StepData) -> bool {
        self.push_step_at(generation_id, data, None)
    }

    fn push_step_at(
        &mut self,
        generation_id: Option<String>,
        mut data: StepData,
        at: Option<(Instant, SystemTime)>,
    ) -> bool {
        if self.steps.len() == MAX_STEPS {
            return !std::mem::replace(&mut self.overflow, true);
        }
        if !self.references_known(&data) && self.missing == 0 && !self.overflow && !self.redacted {
            self.mark_gap(GapReason::NotInstrumented);
        }
        if missing_source_evidence(&data) {
            self.mark_gap(GapReason::NotInstrumented);
        }
        if let StepData::Connection { reply_received, .. } = &mut data {
            self.reply_observed |= *reply_received == Some(true);
            if reply_received.is_some() && self.reply_observed {
                *reply_received = Some(true);
            }
        }
        if let StepData::Route {
            chain: "traffic",
            plane,
            rule_id,
            rules,
            outbound,
            ..
        } = &data
        {
            self.summary.outbound = outbound.clone();
            self.summary.rule_id = rule_id.clone();
            self.summary.rule_generation_id = rule_id.as_ref().and(generation_id.clone());
            self.summary.rule_expression = rule_id.as_ref().and_then(|id| {
                rules
                    .iter()
                    .find(|rule| &rule.rule_id == id)
                    .filter(|rule| record::safe_expression(&rule.expression))
                    .map(|rule| rule.expression.clone())
            });
            self.summary.rule_source = match plane {
                Plane::Kernel => RuleSource::Kernel,
                Plane::Userspace => RuleSource::Recomputed,
            };
            self.mode_recorded = false;
        }
        let (monotonic, observed_at) = at.unwrap_or_else(|| (Instant::now(), SystemTime::now()));
        let elapsed = monotonic.saturating_duration_since(self.started);
        let step = Step {
            seq: self.steps.len() + 1,
            observed_at,
            elapsed,
            generation_id,
            evidence: "observed",
            data,
        };
        self.step_bytes += step.heap_bytes();
        self.steps.push(step);
        let index = self.steps.len() - 1;
        let end = &self.steps[index].data;
        match end {
            StepData::Outbound {
                status: TransportStatus::Started,
                ..
            } => self.open_operations |= 1 << index,
            StepData::Dns(d) if d.status == "started" => self.open_operations |= 1 << index,
            StepData::Dns(d) if d.status == "joined" => (),
            StepData::Outbound { .. } | StepData::Dns(_) => {
                let mut open = self.open_operations;
                while open != 0 {
                    let i = open.trailing_zeros();
                    open &= open - 1;
                    if match (&self.steps[i as usize].data, end) {
                        (
                            StepData::Outbound { attempt_id: a, .. },
                            StepData::Outbound { attempt_id: b, .. },
                        ) => a == b,
                        (StepData::Dns(a), StepData::Dns(b)) => a.lookup_id == b.lookup_id,
                        _ => false,
                    } {
                        self.open_operations &= !(1 << i);
                    }
                }
            }
            _ => (),
        }
        true
    }

    fn mark_gap(&mut self, reason: GapReason) -> bool {
        let flag = match reason {
            GapReason::BufferOverflow => return !std::mem::replace(&mut self.overflow, true),
            GapReason::Redacted => return !std::mem::replace(&mut self.redacted, true),
            GapReason::StartedLate => Missing::StartedLate,
            GapReason::NotInstrumented
            | GapReason::SharedDialContinuesAfterWaiter
            | GapReason::RetirementOwnerLost => Missing::NotInstrumented,
        } as u8;
        let changed = self.missing & flag == 0;
        self.missing |= flag;
        changed
    }

    fn trace_status(&self) -> &'static str {
        if self.missing != 0 || self.overflow || self.redacted {
            "partial"
        } else {
            "complete"
        }
    }

    fn references_known(&self, data: &StepData) -> bool {
        let route = |id: &str| {
            self.steps.iter().any(|step| {
            matches!(&step.data, StepData::Route { evaluation_id, .. } if evaluation_id == id)
        })
        };
        let attempt = |id: &str| {
            self.steps.iter().any(|step| {
            matches!(&step.data, StepData::Outbound { attempt_id, .. } if attempt_id == id)
        })
        };
        let lookup = |id: Uuid| {
            self.steps
                .iter()
                .any(|step| matches!(&step.data, StepData::Dns(data) if data.lookup_id == id))
        };
        match data {
            StepData::Reroute {
                from_evaluation_id,
                to_evaluation_id,
                ..
            } => {
                from_evaluation_id.as_deref().is_none_or(route)
                    && to_evaluation_id.as_deref().is_none_or(route)
            }
            StepData::Outbound { attempt: data, .. } => {
                data.evaluation_id.as_deref().is_none_or(route)
                    && data.parent_attempt_id.as_deref().is_none_or(attempt)
                    && data
                        .lookup_id
                        .as_ref()
                        .is_none_or(|id| Uuid::try_parse(id).is_ok_and(lookup))
            }
            StepData::DnsPolicy {
                lookup_id,
                attempt_id,
                ..
            } => {
                lookup_id.is_none_or(lookup)
                    && attempt_id.is_none_or(|id| {
                        let mut text = Uuid::encode_buffer();
                        attempt(id.hyphenated().encode_lower(&mut text))
                    })
            }
            StepData::Dns(data) => {
                data.parent_lookup_id.is_none_or(lookup)
                    && data.attempt_id.is_none_or(|id| {
                        let mut text = Uuid::encode_buffer();
                        attempt(id.hyphenated().encode_lower(&mut text))
                    })
                    && data.route_evaluation_ids.iter().all(|id| route(id))
            }
            StepData::Connection {
                attempt_id,
                lookup_id,
                ..
            } => {
                attempt_id.as_deref().is_none_or(attempt)
                    && lookup_id
                        .as_ref()
                        .is_none_or(|id| Uuid::try_parse(id).is_ok_and(lookup))
            }
            _ => true,
        }
    }
}

fn missing_source_evidence(data: &StepData) -> bool {
    let incomplete_selection = |rows: &[record::Selection]| {
        rows.iter().any(|row| {
            matches!(
                row.policy,
                "urltest" | "url_test" | "load_balance" | "loadbalance" | "fallback" | "score"
            ) && row.selection.is_none()
        })
    };
    match data {
        StepData::Route {
            rules,
            input,
            chain,
            dns_action,
            ..
        } => {
            input.is_none()
                || rules.is_empty()
                || rules.iter().any(|rule| {
                    rule.result == "indeterminate"
                        || rule
                            .conditions
                            .iter()
                            .any(|condition| condition.result == "indeterminate")
                })
                || (matches!(*chain, "dns_request" | "dns_response") && dns_action.is_none())
        }
        StepData::Outbound { attempt, .. } => {
            attempt.routing_source == super::vocab::RoutingSource::Unknown
                || attempt.mode_override == "unknown"
                || incomplete_selection(&attempt.selection_path)
        }
        StepData::Connection { selections, .. } => incomplete_selection(selections),
        _ => false,
    }
}

fn display_text(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_TEXT && !value.chars().any(char::is_control)
}

fn bounded_display(value: &str, redacted: &mut bool, overflow: &mut bool) -> Option<String> {
    if value.is_empty() || value.chars().any(char::is_control) {
        *redacted = true;
        return None;
    }
    let mut end = value.len().min(MAX_TEXT);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    *overflow |= end < value.len();
    Some(value[..end].to_owned())
}

fn safe_text(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_TEXT
        && !value
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\' | '@'))
}

fn safe_optional(value: Option<&str>, redacted: &mut bool) -> Option<String> {
    value.and_then(|value| {
        if safe_text(value) {
            Some(value.to_owned())
        } else {
            *redacted = true;
            None
        }
    })
}

#[cfg(test)]
mod tests;
