//! Bounded process-local invalidations. Replay and live attachment share one lock.

use std::{
    collections::VecDeque,
    io::{self, Write},
    pin::Pin,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, SystemTime},
};

#[cfg(test)]
use axum::extract::Request;
use axum::http::StatusCode;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use futures::{Stream, task::AtomicWaker};
use hkdf::Hkdf;
use parking_lot::Mutex;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::time::{Instant, Interval, MissedTickBehavior};
use uuid::Uuid;

use super::MAX_SAFE_UINT;
use super::{ApiError, ErrorCode, error, timestamp, types::RequestId};
use crate::observe::Events;

pub(super) mod http;
mod socket;
pub(crate) use socket::SocketErrorEmitter;

pub(super) const MAX_EVENTS: usize = 512;
pub(super) const MAX_CLIENTS: usize = 16;
const CLIENT_QUEUE: usize = 64;
const MAX_PAYLOAD_BYTES: usize = 4096;
const MAX_RETAINED_BYTES: usize = MAX_EVENTS * MAX_PAYLOAD_BYTES;
pub(super) const RETENTION: Duration = Duration::from_secs(60);
pub(super) const HEARTBEAT: Duration = Duration::from_secs(15);
// Signed cursors distinguish an after-record checkpoint from the record itself.
const CHECKPOINT_BIT: u64 = 1 << 63;

/// Notification kinds; the discriminant is the `kinds` filter bit.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    StreamReady,
    RuntimeUpdated,
    FlowUpdated,
    FlowGap,
    OperationUpdated,
    GenerationChanged,
    SocketError,
    Log,
}

/// The kinds an event subscriber may filter on.
const KINDS: [Kind; 7] = [
    Kind::StreamReady,
    Kind::RuntimeUpdated,
    Kind::FlowUpdated,
    Kind::FlowGap,
    Kind::OperationUpdated,
    Kind::GenerationChanged,
    Kind::SocketError,
];

pub(super) fn kind_names() -> [&'static str; KINDS.len()] {
    KINDS.map(Kind::name)
}

impl Kind {
    const fn name(self) -> &'static str {
        match self {
            Self::StreamReady => "stream.ready",
            Self::RuntimeUpdated => "runtime.updated",
            Self::FlowUpdated => "flow.updated",
            Self::FlowGap => "flow.gap",
            Self::OperationUpdated => "operation.updated",
            Self::GenerationChanged => "generation.changed",
            Self::SocketError => "x-honk.socket_error",
            Self::Log => "log",
        }
    }

    fn parse(name: &str) -> Option<Self> {
        KINDS.into_iter().find(|kind| kind.name() == name)
    }

    const fn bit(self) -> u8 {
        1 << self as u8
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StreamKind {
    Events,
    Logs,
}

#[derive(Clone)]
pub(super) struct Filter {
    kinds: u8,
    flow_id: Option<String>,
    logs: Option<(u8, Option<String>)>,
    binding: [u8; 32],
}

impl Filter {
    fn new(kinds: u8, flow_id: Option<String>) -> Self {
        let mut hash = Sha256::new();
        hash.update(b"events");
        hash.update([kinds, u8::from(flow_id.is_some())]);
        if let Some(id) = &flow_id {
            hash.update(id.as_bytes());
        }
        Self {
            kinds,
            flow_id,
            logs: None,
            binding: hash.finalize().into(),
        }
    }

    pub(super) fn logs(level: u8, target: Option<String>) -> Self {
        let mut hash = Sha256::new();
        hash.update(b"logs");
        hash.update([level, u8::from(target.is_some())]);
        if let Some(target) = &target {
            hash.update(target.as_bytes());
        }
        Self {
            kinds: 0,
            flow_id: None,
            logs: Some((level, target)),
            binding: hash.finalize().into(),
        }
    }

    fn matches(&self, record: &Record) -> bool {
        if let Some((level, target)) = &self.logs {
            return record.logs.is_some_and(|(severity, module)| {
                severity <= *level
                    && target
                        .as_ref()
                        .is_none_or(|target| module.starts_with(target))
            });
        }
        self.kinds & record.kind.bit() != 0
            && (!matches!(record.kind, Kind::FlowUpdated | Kind::FlowGap)
                || self.flow_id.is_none()
                || (record.kind == Kind::FlowGap && record.flow_id.is_none())
                || self.flow_id.as_deref() == record.flow_id.as_deref())
    }
}

enum Payload {
    Encoded(Bytes),
    Update {
        prefix: Arc<str>,
        at: SystemTime,
        revision: u64,
        bytes: OnceLock<Bytes>,
    },
}

struct Record {
    seq: u64,
    stamp: u64,
    nonce: [u8; 16],
    created: Instant,
    kind: Kind,
    flow_id: Option<String>,
    logs: Option<(u8, &'static str)>,
    payload: Payload,
    charge: usize,
    frame: OnceLock<([u8; 32], Bytes)>,
}

impl Record {
    fn data(&self) -> &Bytes {
        match &self.payload {
            Payload::Encoded(bytes) => bytes,
            Payload::Update { prefix, at, revision, bytes } => bytes.get_or_init(|| {
                #[cfg(test)]
                tests::ENCODES.set(tests::ENCODES.get() + 1);
                let id = self.flow_id.as_deref().expect("validated flow update");
                let mut json = Vec::with_capacity(update_bound(prefix, id, *revision));
                write!(json, r#"{prefix}{}","resource_id":"{id}","revision":{revision},"href":"/api/v1/flows/{id}"}}"#, timestamp(*at)).unwrap();
                json.into()
            }),
        }
    }
}

// RFC3339 with milliseconds takes at most 27 bytes, including a signed six-digit year.
fn update_bound(prefix: &str, id: &str, revision: u64) -> usize {
    prefix.len()
        + 27
        + r#"","resource_id":"","revision":,"href":"/api/v1/flows/"}"#.len()
        + 2 * id.len()
        + revision.ilog10() as usize
        + 1
}

struct Subscriber {
    filter: Filter,
    queue: VecDeque<Arc<Record>>,
    closed: bool,
    waker: AtomicWaker,
    lease: Option<super::settings::StreamLease>,
}

impl Subscriber {
    fn close(&mut self) {
        self.closed = true;
        self.lease = None;
        self.queue = VecDeque::new();
        self.waker.wake();
    }
}

struct State {
    records: VecDeque<Arc<Record>>,
    subscribers: [Option<Subscriber>; MAX_CLIENTS],
    sequence: u64,
    evicted_through: u64,
    signer: Hkdf<Sha256>,
    stopped: bool,
    enabled: bool,
    limit: usize,
    retained_bytes: usize,
}

impl State {
    fn prune(&mut self, now: Instant) {
        while self
            .records
            .front()
            .is_some_and(|record| now.duration_since(record.created) >= RETENTION)
        {
            self.evict();
        }
    }

    fn evict(&mut self) {
        if let Some(record) = self.records.pop_front() {
            self.evicted_through = record.seq;
            self.retained_bytes -= record.charge;
            if record.logs.is_some() {
                for subscriber in self.subscribers.iter_mut().flatten() {
                    if subscriber
                        .queue
                        .front()
                        .is_some_and(|queued| queued.seq <= record.seq)
                    {
                        subscriber.close();
                    }
                }
            }
        }
    }

    fn close_clients(&mut self) {
        for subscriber in self.subscribers.iter_mut().flatten() {
            subscriber.close();
        }
    }
}

pub(crate) struct EventHub {
    instance_id: String,
    update_prefix: Arc<str>,
    started: Instant,
    state: Mutex<State>,
    kind: StreamKind,
    epoch: AtomicU64,
}

impl EventHub {
    pub(crate) fn new(instance_id: String) -> Self {
        Self::with_kind(instance_id, StreamKind::Events)
    }

    pub(super) fn logs(instance_id: String) -> Self {
        Self::with_kind(instance_id, StreamKind::Logs)
    }

    fn with_kind(instance_id: String, kind: StreamKind) -> Self {
        assert!(
            !instance_id.is_empty() && instance_id.len() <= 256,
            "invalid native instance ID"
        );
        let signer = new_signer(&instance_id);
        Self {
            update_prefix: format!(
                r#"{{"instance_id":{},"observed_at":""#,
                serde_json::to_string(&instance_id).unwrap()
            )
            .into(),
            instance_id,
            started: Instant::now(),
            kind,
            epoch: AtomicU64::new(1),
            state: Mutex::new(State {
                records: VecDeque::new(),
                subscribers: std::array::from_fn(|_| None),
                sequence: 0,
                evicted_through: 0,
                signer,
                stopped: false,
                enabled: true,
                limit: MAX_EVENTS,
                retained_bytes: 0,
            }),
        }
    }

    fn publish_kind(&self, kind: Kind, flow: Option<&str>, make: impl FnOnce() -> Option<Payload>) {
        let epoch = self.capture_epoch();
        if !epoch.is_multiple_of(2) {
            self.publish_record(make().map(|p| (kind, p)), flow, None, epoch);
        }
    }

    pub(super) fn publish(&self, kind: &str, data: Value, flow_id: Option<&str>) {
        let epoch = self.capture_epoch();
        if !epoch.is_multiple_of(2) {
            let payload = self
                .payload(kind, &data, flow_id)
                .map(|(kind, bytes)| (kind, Payload::Encoded(bytes)));
            self.publish_record(payload, flow_id, None, epoch);
        }
    }

    fn payload(&self, kind: &str, data: &Value, flow_id: Option<&str>) -> Option<(Kind, Bytes)> {
        let kind = Kind::parse(kind)?;
        let mut payload = json!({
            "instance_id": self.instance_id,
            "observed_at": timestamp(SystemTime::now()),
        });
        let object = payload.as_object_mut()?;
        match kind {
            Kind::SocketError if flow_id.is_none() => {
                let ip: std::net::IpAddr = data.get("dialed_ip")?.as_str()?.parse().ok()?;
                let reason = data.get("os_error")?.as_str()?;
                let _: honk_outbound::socket_error::SocketOsError =
                    serde::Deserialize::deserialize(serde::de::value::StrDeserializer::<
                        serde::de::value::Error,
                    >::new(reason))
                    .ok()?;
                object.insert("dialed_ip".into(), json!(ip.to_canonical()));
                object.insert("os_error".into(), json!(reason));
            }
            _ => return None,
        }
        let bytes = serde_json::to_vec(&payload).ok()?;
        (bytes.len() <= MAX_PAYLOAD_BYTES).then_some((kind, Bytes::from(bytes)))
    }

    fn encoded(&self, mut fields: Value) -> Payload {
        fields["instance_id"] = json!(self.instance_id);
        fields["observed_at"] = json!(timestamp(SystemTime::now()));
        let bytes = serde_json::to_vec(&fields).expect("event fields serialize");
        Payload::Encoded(bytes.into())
    }

    fn publish_update(&self, flow_id: &str, revision: u64, clock: impl FnOnce() -> SystemTime) {
        self.publish_kind(Kind::FlowUpdated, Some(flow_id), || {
            identifier(flow_id)?;
            (1..=MAX_SAFE_UINT)
                .contains(&revision)
                .then(|| Payload::Update {
                    prefix: self.update_prefix.clone(),
                    at: clock(),
                    revision,
                    bytes: OnceLock::new(),
                })
        });
    }

    pub(super) fn publish_log(&self, level: u8, target: &'static str, payload: Bytes, epoch: u64) {
        self.publish_record(
            Some((Kind::Log, Payload::Encoded(payload))),
            None,
            Some((level, target)),
            epoch,
        );
    }

    pub(super) fn reject_log(&self, epoch: u64) {
        self.publish_record(None, None, None, epoch);
    }

    fn publish_record(
        &self,
        payload: Option<(Kind, Payload)>,
        flow_id: Option<&str>,
        logs: Option<(u8, &'static str)>,
        epoch: u64,
    ) {
        let mut state = self.state.lock();
        if state.stopped || !state.enabled || self.epoch.load(Ordering::Acquire) != epoch {
            return;
        }
        let now = Instant::now();
        state.prune(now);
        let Some((kind, payload, len)) = payload.and_then(|(kind, data)| {
            let len = match &data {
                Payload::Encoded(bytes) => bytes.len(),
                Payload::Update {
                    prefix, revision, ..
                } => update_bound(prefix, flow_id?, *revision),
            };
            (len <= MAX_PAYLOAD_BYTES).then_some((kind, data, len))
        }) else {
            // A refused notification is a replay discontinuity, not a silent skip.
            state.close_clients();
            state.records.clear();
            state.retained_bytes = 0;
            state.evicted_through = state.sequence;
            state.signer = new_signer(&self.instance_id);
            return;
        };
        let Some(sequence) = state
            .sequence
            .checked_add(1)
            .filter(|sequence| *sequence < CHECKPOINT_BIT)
        else {
            state.stopped = true;
            state.close_clients();
            return;
        };
        let Ok(stamp) = u64::try_from(now.duration_since(self.started).as_nanos()) else {
            state.stopped = true;
            state.close_clients();
            return;
        };
        state.sequence = sequence;
        let record = Arc::new(Record {
            seq: sequence,
            stamp,
            nonce: *Uuid::new_v4().as_bytes(),
            created: now,
            kind,
            flow_id: flow_id.map(str::to_owned),
            payload,
            charge: size_of::<Record>()
                + 2 * size_of::<usize>()
                + flow_id.map_or(0, str::len)
                + len * 2
                + kind.name().len()
                + 150,
            logs,
            frame: OnceLock::new(),
        });
        let retained_bytes = record.charge;
        while state.records.len() >= state.limit
            || state.retained_bytes + retained_bytes > MAX_RETAINED_BYTES
        {
            state.evict();
        }
        state.retained_bytes += retained_bytes;
        state.records.push_back(Arc::clone(&record));
        for subscriber in state.subscribers.iter_mut().flatten() {
            if subscriber.closed || !subscriber.filter.matches(&record) {
                continue;
            }
            if record.kind == Kind::FlowUpdated
                && let Some(index) = subscriber.queue.iter().position(|queued| {
                    queued.kind == Kind::FlowUpdated && queued.flow_id == record.flow_id
                })
            {
                // Reappend at the tail: replacing in place would reorder signed cursors.
                subscriber.queue.remove(index);
            }
            if subscriber.queue.len() == CLIENT_QUEUE {
                subscriber.close();
            } else {
                subscriber.queue.push_back(Arc::clone(&record));
                subscriber.waker.wake();
            }
        }
    }

    /// Test seam: the kinds of the buffered notifications, oldest first.
    #[cfg(test)]
    pub(crate) fn buffered_kinds(&self) -> Vec<&'static str> {
        let state = self.state.lock();
        state
            .records
            .iter()
            .map(|record| record.kind.name())
            .collect()
    }

    pub(super) fn capture_epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    fn has_active_recording(&self) -> bool {
        !self.capture_epoch().is_multiple_of(2)
    }

    pub(crate) fn shutdown(&self) {
        let mut state = self.state.lock();
        if !self.epoch.load(Ordering::Acquire).is_multiple_of(2) {
            self.epoch.fetch_add(1, Ordering::AcqRel);
        }
        state.stopped = true;
        state.close_clients();
        state.records = VecDeque::new();
        state.retained_bytes = 0;
    }

    pub(super) fn set_limit(&self, limit: usize) {
        assert!((1..=MAX_EVENTS).contains(&limit), "validated stream limit");
        let mut state = self.state.lock();
        state.limit = limit;
        while state.records.len() > limit {
            state.evict();
        }
        state.records.shrink_to_fit();
    }

    pub(super) fn set_recording(&self, enabled: bool) {
        let mut state = self.state.lock();
        if state.enabled == enabled || state.stopped {
            return;
        }
        self.epoch.fetch_add(1, Ordering::AcqRel);
        state.enabled = enabled;
        if !enabled {
            state.close_clients();
            state.records = VecDeque::new();
            state.retained_bytes = 0;
            // Rotating the signer rejects every earlier cursor.
            state.signer = new_signer(&self.instance_id);
        }
    }

    pub(super) fn operation_updated(&self, data: Value) {
        self.publish_kind(Kind::OperationUpdated, None, || {
            let id = identifier(data.get("resource_id")?.as_str()?)?;
            let status = data.get("status")?.as_str()?;
            if !matches!(status, "queued" | "running" | "succeeded" | "failed") {
                return None;
            }
            let mut payload = json!({
                "resource_id": id,
                "status": status,
                "href": format!("/api/v1/operations/{id}"),
            });
            if let Some(target) = data.get("target_id") {
                payload["target_id"] = json!(identifier(target.as_str()?)?);
            }
            Some(self.encoded(payload))
        });
    }

    pub(super) fn subscribe(
        self: &Arc<Self>,
        filter: Filter,
        cursor: Option<&str>,
        id: &RequestId,
    ) -> Result<Subscription, ApiError> {
        if (self.kind == StreamKind::Logs) != filter.logs.is_some() {
            return Err(expired(id));
        }
        let mut state = self.state.lock();
        let now = Instant::now();
        state.prune(now);
        let cutoff = state.sequence;
        let replay = cursor
            .map(|cursor| self.resume_sequence(&state, cursor, &filter, now, id))
            .transpose()?
            .map(|after| (after, cutoff));
        if state.stopped {
            return Err(error(
                StatusCode::SERVICE_UNAVAILABLE,
                ErrorCode::TemporarilyUnavailable,
                "Event stream is unavailable",
                id,
            ));
        }
        let slot = state
            .subscribers
            .iter()
            .position(Option::is_none)
            .ok_or_else(|| {
                error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    ErrorCode::TemporarilyUnavailable,
                    "Event subscriber limit reached",
                    id,
                )
            })?;
        let stamp =
            u64::try_from(now.duration_since(self.started).as_nanos()).map_err(|_| expired(id))?;
        let ready_id = match cursor {
            Some(cursor) => cursor.to_owned(),
            None => encode_cursor(
                &state.signer,
                cutoff | CHECKPOINT_BIT,
                stamp,
                Uuid::new_v4().as_bytes(),
                &filter.binding,
            ),
        };
        let ready = frame(
            "stream.ready",
            &ready_id,
            &serde_json::to_vec(&json!({
                "instance_id": self.instance_id,
                "observed_at": timestamp(SystemTime::now()),
            }))
            .expect("event data is serializable"),
        );
        state.subscribers[slot] = Some(Subscriber {
            filter,
            queue: VecDeque::new(),
            closed: false,
            waker: AtomicWaker::new(),
            lease: None,
        });
        let mut heartbeat = tokio::time::interval_at(now + HEARTBEAT, HEARTBEAT);
        heartbeat.set_missed_tick_behavior(MissedTickBehavior::Skip);
        Ok(Subscription {
            hub: Arc::clone(self),
            slot,
            replay,
            ready: Some(ready),
            heartbeat,
            ended: false,
        })
    }

    #[cfg(test)]
    pub(super) fn subscribe_for_test(
        self: &Arc<Self>,
        request: &Request,
    ) -> Result<Subscription, ApiError> {
        let id = RequestId("attachment-test".into());
        let (filter, cursor, _) = http::request_options(request, &id)?;
        self.subscribe(filter, cursor.as_deref(), &id)
    }

    fn resume_sequence(
        &self,
        state: &State,
        cursor: &str,
        filter: &Filter,
        now: Instant,
        id: &RequestId,
    ) -> Result<u64, ApiError> {
        let mut bytes = [0u8; 96];
        if cursor.len() != 128 || URL_SAFE_NO_PAD.decode_slice(cursor, &mut bytes) != Ok(96) {
            return Err(expired(id));
        }
        let mut signature = [0u8; 32];
        state
            .signer
            .expand(&bytes[..64], &mut signature)
            .expect("fixed HKDF length");
        let encoded_seq = u64::from_be_bytes(bytes[..8].try_into().expect("fixed cursor length"));
        let checkpoint = encoded_seq & CHECKPOINT_BIT != 0;
        let seq = encoded_seq & !CHECKPOINT_BIT;
        let stamp = u64::from_be_bytes(bytes[8..16].try_into().expect("fixed cursor length"));
        let age = now
            .duration_since(self.started)
            .as_nanos()
            .checked_sub(u128::from(stamp));
        if signature.ct_eq(&bytes[64..]).unwrap_u8() != 1
            || bytes[32..64] != filter.binding
            || seq > state.sequence
            || seq < state.evicted_through
            || (!checkpoint && state.evicted_through != 0 && seq == state.evicted_through)
            || age.is_none_or(|age| age >= RETENTION.as_nanos())
        {
            return Err(expired(id));
        }
        Ok(seq)
    }
}

pub(super) struct Subscription {
    hub: Arc<EventHub>,
    slot: usize,
    replay: Option<(u64, u64)>,
    ready: Option<Bytes>,
    heartbeat: Interval,
    ended: bool,
}

impl Subscription {
    pub(super) fn attach(&mut self, lease: super::settings::StreamLease) {
        let mut state = self.hub.state.lock();
        if let Some(subscriber) = &mut state.subscribers[self.slot]
            && !subscriber.closed
        {
            subscriber.lease = Some(lease);
        }
    }
}

impl Stream for Subscription {
    type Item = Result<Bytes, io::Error>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.ended {
            return Poll::Ready(None);
        }
        let mut state = this.hub.state.lock();
        let now = Instant::now();
        state.prune(now);
        let closed = state.subscribers[this.slot]
            .as_ref()
            .is_none_or(|sub| sub.closed);
        let replay_lost = this
            .replay
            .is_some_and(|(after, cutoff)| after < cutoff && state.evicted_through > after);
        if closed || replay_lost {
            if let Some(subscriber) = &mut state.subscribers[this.slot] {
                subscriber.close();
            }
            this.ended = true;
            this.ready = None;
            return Poll::Ready(Some(Err(io::Error::new(
                io::ErrorKind::ConnectionAborted,
                "event subscription ended",
            ))));
        }
        if let Some(ready) = this.ready.take() {
            return Poll::Ready(Some(Ok(ready)));
        }
        if let Some((after, cutoff)) = this.replay {
            let filter = &state.subscribers[this.slot]
                .as_ref()
                .expect("live subscriber")
                .filter;
            if let Some(record) = state
                .records
                .iter()
                .find(|record| record.seq > after && record.seq <= cutoff && filter.matches(record))
            {
                this.replay = Some((record.seq, cutoff));
                return Poll::Ready(Some(Ok(record_frame(&state.signer, record, filter))));
            }
            this.replay = None;
        }
        let subscriber = state.subscribers[this.slot]
            .as_mut()
            .expect("live subscriber");
        if let Some(record) = subscriber.queue.pop_front() {
            if now.duration_since(record.created) >= RETENTION {
                subscriber.close();
                this.ended = true;
                return Poll::Ready(Some(Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "event subscription ended",
                ))));
            }
            return Poll::Ready(Some(Ok(record_frame(
                &state.signer,
                &record,
                &state.subscribers[this.slot]
                    .as_ref()
                    .expect("live subscriber")
                    .filter,
            ))));
        }
        subscriber.waker.register(cx.waker());
        drop(state);
        this.heartbeat
            .poll_tick(cx)
            .map(|_| Some(Ok(Bytes::from_static(b": heartbeat\n\n"))))
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        self.hub.state.lock().subscribers[self.slot] = None;
    }
}

fn new_signer(instance_id: &str) -> Hkdf<Sha256> {
    Hkdf::<Sha256>::new(Some(instance_id.as_bytes()), Uuid::new_v4().as_bytes())
}

fn encode_cursor(
    signer: &Hkdf<Sha256>,
    seq: u64,
    stamp: u64,
    nonce: &[u8; 16],
    binding: &[u8; 32],
) -> String {
    let mut bytes = [0u8; 96];
    bytes[..8].copy_from_slice(&seq.to_be_bytes());
    bytes[8..16].copy_from_slice(&stamp.to_be_bytes());
    bytes[16..32].copy_from_slice(nonce);
    bytes[32..64].copy_from_slice(binding);
    let (input, tag) = bytes.split_at_mut(64);
    signer.expand(input, tag).expect("fixed HKDF length");
    URL_SAFE_NO_PAD.encode(bytes)
}

fn record_frame(signer: &Hkdf<Sha256>, record: &Record, filter: &Filter) -> Bytes {
    let encode = || {
        let cursor = encode_cursor(
            signer,
            record.seq,
            record.stamp,
            &record.nonce,
            &filter.binding,
        );
        frame(record.kind.name(), &cursor, record.data())
    };
    let (binding, bytes) = record.frame.get_or_init(|| (filter.binding, encode()));
    if *binding == filter.binding {
        bytes.clone()
    } else {
        encode()
    }
}

fn frame(kind: &str, cursor: &str, payload: &[u8]) -> Bytes {
    let mut bytes = Vec::with_capacity(kind.len() + cursor.len() + payload.len() + 22);
    bytes.extend_from_slice(b"event: ");
    bytes.extend_from_slice(kind.as_bytes());
    bytes.extend_from_slice(b"\nid: ");
    bytes.extend_from_slice(cursor.as_bytes());
    bytes.extend_from_slice(b"\ndata: ");
    bytes.extend_from_slice(payload);
    bytes.extend_from_slice(b"\n\n");
    Bytes::from(bytes)
}

fn identifier(id: &str) -> Option<&str> {
    (!id.is_empty()
        && id.len() <= 256
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:".contains(&byte)))
    .then_some(id)
}

fn expired(id: &RequestId) -> ApiError {
    error(
        StatusCode::CONFLICT,
        ErrorCode::EventCursorExpired,
        "Event cursor expired; reconnect without it",
        id,
    )
}

impl Events for EventHub {
    fn flow_updated(&self, flow_id: &str, revision: u64) {
        self.publish_update(flow_id, revision, SystemTime::now);
    }
    fn runtime_updated(&self) {
        self.publish_kind(Kind::RuntimeUpdated, None, || {
            Some(self.encoded(json!({"href":"/api/v1/runtime"})))
        });
    }
    fn generation_changed(&self, previous: u64, generation: u64) {
        self.publish_kind(Kind::GenerationChanged, None, || {
            let previous = format!("{}:{previous}", self.instance_id);
            let current = format!("{}:{generation}", self.instance_id);
            Some(self.encoded(json!({"previous_generation_id":identifier(&previous)?,"generation_id":identifier(&current)?})))
        });
    }
    fn flow_gap(&self, flow_id: Option<&str>, reason: &'static str, dropped_records: u64) {
        self.publish_kind(Kind::FlowGap, flow_id, || {
            (matches!(reason, "evicted" | "recording_changed" | "buffer_overflow") && flow_id.is_none_or(|id| identifier(id).is_some()))
                .then(|| self.encoded(json!({"resource_id":flow_id,"reason":reason,"dropped_records":dropped_records.to_string()})))
        });
    }
}

#[cfg(test)]
fn request_id() -> RequestId {
    RequestId("test-request".into())
}

#[cfg(test)]
mod tests;
