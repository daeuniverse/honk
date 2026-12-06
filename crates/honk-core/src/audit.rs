//! Best-effort client DNS audit, independent of API observation and log filters.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use serde_json::json;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

use crate::dns::outcome::DnsOutcome;
use crate::dns::query::IngressProfile;
use crate::dns::response::presentation;

const QUEUE_LEN: usize = 1024;
const QUEUE_BYTES: usize = 8 * 1024 * 1024;
const MAX_EVENT_BYTES: usize = 4 * 1024 * 1024;
const WIRE_LIMIT: usize = u16::MAX as usize;

mod transport;
pub(crate) use transport::DnsAuditWorker;

#[derive(Clone)]
struct Identity {
    hostname: String,
    app_name: String,
}

impl Identity {
    fn from_config(global: &honk_config::config::GlobalConfig) -> Self {
        let hostname = if global.syslog_hostname.is_empty() {
            std::fs::read_to_string("/proc/sys/kernel/hostname")
                .ok()
                .map(|name| Self::system_hostname(&name))
                .unwrap_or_else(|| "-".into())
        } else {
            global.syslog_hostname.clone()
        };
        Self {
            hostname,
            app_name: global.syslog_app_name.clone(),
        }
    }

    fn system_hostname(name: &str) -> String {
        let name = name.strip_suffix('\n').unwrap_or(name);
        if honk_config::check::valid_syslog_header_field(name, 255) {
            name.into()
        } else {
            "-".into()
        }
    }

    fn header(&self, time: SystemTime, cee: bool) -> String {
        format!(
            "<134>1 {} {} {} - dns.query - {}",
            timestamp(time),
            self.hostname,
            self.app_name,
            if cee { "@cee: " } else { "" }
        )
    }
}

#[derive(Default)]
struct Counters {
    dropped: AtomicU64,
    invalid: AtomicU64,
    send_failed: AtomicU64,
    connect_failed: AtomicU64,
    submitted: AtomicU64,
}

#[derive(Clone, Default)]
pub(crate) struct DnsAudit {
    sender: Option<mpsc::Sender<Entry>>,
    admission: Arc<Admission>,
}

struct Admission {
    counters: Counters,
    bytes: Arc<Semaphore>,
    stopped: std::sync::atomic::AtomicBool,
}

impl Default for Admission {
    fn default() -> Self {
        Self {
            counters: Counters::default(),
            bytes: Arc::new(Semaphore::new(QUEUE_BYTES)),
            stopped: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

impl Admission {
    fn saturated(&self, saturation: &'static str) {
        self.counters.dropped.fetch_add(1, Ordering::Relaxed);
        crate::logging::warn_throttled!(
            saturation,
            action = "drop",
            "DNS syslog audit queue saturated"
        );
    }
}

struct Request {
    started: SystemTime,
    source: SocketAddr,
    ingress: IngressProfile,
    query: Box<[u8]>,
    _query_memory: Option<OwnedSemaphorePermit>,
}

struct Entry {
    request: Request,
    completed: SystemTime,
    duration: Duration,
    upstream: Option<Box<str>>,
    response: Option<Box<[u8]>>,
    _response_memory: Option<OwnedSemaphorePermit>,
}

pub(crate) struct DnsAuditQuery {
    started: tokio::time::Instant,
    admission: Arc<Admission>,
    permit: Option<mpsc::OwnedPermit<Entry>>,
    request: Option<Request>,
}

impl DnsAudit {
    pub(crate) fn begin_udp(&self, query: &[u8], source: SocketAddr) -> Option<DnsAuditQuery> {
        self.sender.as_ref()?;
        let ingress = crate::dns::query::validate_exact_dns_query(query).map_or(
            IngressProfile::Udp {
                advertised_size: 512,
            },
            |query| query.ingress(),
        );
        self.begin(query, ingress, source)
    }

    pub(crate) fn begin(
        &self,
        query: &[u8],
        ingress: IngressProfile,
        source: SocketAddr,
    ) -> Option<DnsAuditQuery> {
        let sender = self.sender.as_ref()?;
        if self.admission.stopped.load(Ordering::Acquire) {
            return None;
        }
        if query.len() > WIRE_LIMIT {
            self.admission
                .counters
                .invalid
                .fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let permit = match sender.clone().try_reserve_owned() {
            Ok(permit) => permit,
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.admission.saturated("slots");
                return None;
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.admission
                    .counters
                    .dropped
                    .fetch_add(1, Ordering::Relaxed);
                return None;
            }
        };
        let query_memory = match Arc::clone(&self.admission.bytes)
            .try_acquire_many_owned((query.len() + size_of::<Entry>()) as u32)
        {
            Ok(memory) => memory,
            Err(_) => {
                self.admission.saturated("bytes");
                return None;
            }
        };
        let started = SystemTime::now();
        Some(DnsAuditQuery {
            started: tokio::time::Instant::now(),
            admission: Arc::clone(&self.admission),
            permit: Some(permit),
            request: Some(Request {
                started,
                source,
                ingress,
                query: query.into(),
                _query_memory: Some(query_memory),
            }),
        })
    }
}

impl DnsAuditQuery {
    pub(crate) fn discard(mut self) {
        self.request.take();
        self.permit.take();
    }

    pub(crate) fn finish(mut self, response: &[u8], outcome: Option<&DnsOutcome>) {
        let completed = (SystemTime::now(), self.started.elapsed());
        let upstream = outcome.and_then(|outcome| {
            if outcome.is_cached() {
                Some("cache")
            } else {
                outcome.final_upstream()
            }
        });
        let memory = response
            .len()
            .checked_add(upstream.map_or(0, str::len))
            .filter(|_| response.len() <= WIRE_LIMIT)
            .and_then(|bytes| u32::try_from(bytes).ok())
            .and_then(|bytes| {
                Arc::clone(&self.admission.bytes)
                    .try_acquire_many_owned(bytes)
                    .ok()
            });
        let Some(memory) = memory else {
            self.admission.saturated("bytes");
            self.discard();
            return;
        };
        self.publish(
            completed,
            Some(response.into()),
            upstream.map(Into::into),
            Some(memory),
        );
    }

    fn publish(
        &mut self,
        completed: (SystemTime, Duration),
        response: Option<Box<[u8]>>,
        upstream: Option<Box<str>>,
        memory: Option<OwnedSemaphorePermit>,
    ) {
        if let (Some(permit), Some(request)) = (self.permit.take(), self.request.take()) {
            if self.admission.stopped.load(Ordering::Acquire) {
                self.admission
                    .counters
                    .dropped
                    .fetch_add(1, Ordering::Relaxed);
                return;
            }
            permit.send(Entry {
                request,
                completed: completed.0,
                duration: completed.1,
                upstream,
                response,
                _response_memory: memory,
            });
        }
    }
}

impl Drop for DnsAuditQuery {
    fn drop(&mut self) {
        if self.request.is_some() {
            self.publish(
                (SystemTime::now(), self.started.elapsed()),
                None,
                None,
                None,
            );
        }
    }
}

fn timestamp(time: SystemTime) -> String {
    chrono::DateTime::<chrono::Utc>::from(time).to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

fn encode(entry: &Entry, id: &str) -> Result<serde_json::Value, presentation::ProjectionError> {
    let request = &entry.request;
    let question = presentation::question(&request.query, request.ingress)?;
    let mut budget = MAX_EVENT_BYTES;
    // Strict response admission validates record boundaries, not every RDATA, so a
    // delivered response may still be unrenderable; the query is audited regardless.
    let (answers, omitted) = match entry.response.as_deref().map(|response| {
        presentation::answers::project(&request.query, response, request.ingress, &mut budget)
    }) {
        None => (Some(Vec::new()), None),
        Some(Ok(answers)) => (Some(answers), None),
        Some(Err(presentation::ProjectionError::Invalid)) => (None, Some("invalid")),
        Some(Err(presentation::ProjectionError::Budget)) => (None, Some("budget")),
    };
    let (answer_ips, answer_cnames, answer_types) =
        answer_indexes(answers.as_deref().unwrap_or_default());
    let client_ip = request.source.ip().to_canonical();
    let rcode = entry.response.as_deref().map(presentation::answers::status);
    let message = format!(
        "DNS {} {} {} {}: {} answers={}",
        client_ip,
        question.name,
        question.rtype,
        question.class,
        rcode.as_deref().unwrap_or("cancelled"),
        answers.as_ref().map_or_else(
            || omitted.unwrap_or_default().to_owned(),
            |answers| answers.len().to_string()
        )
    );
    Ok(json!({
        "schema_version": 1, "event": "dns.query", "event_id": id,
        "message": message,
        "query_time": timestamp(request.started), "completed_at": timestamp(entry.completed),
        "duration_ms": entry.duration.as_micros() as f64 / 1000.0,
        "upstream": entry.upstream,
        "client_ip": client_ip, "client_port": request.source.port(),
        "transport": match request.ingress { IngressProfile::Tcp => "tcp", _ => "udp" },
        "domain": question.name, "qtype": question.rtype, "qclass": question.class,
        "result": if entry.response.is_some() { "response" } else { "cancelled" },
        "rcode": rcode,
        "response_truncated": entry.response.as_deref().is_some_and(crate::dns::response::is_truncated),
        "answers": answers, "answers_omitted": omitted,
        "answer_ips": answer_ips, "answer_cnames": answer_cnames, "answer_types": answer_types
    }))
}

fn answer_indexes(answers: &[presentation::DnsAnswer]) -> (Vec<&str>, Vec<&str>, Vec<&str>) {
    let mut ips = Vec::new();
    let mut cnames = Vec::new();
    let mut types = Vec::new();
    let mut seen_ips = std::collections::HashSet::new();
    let mut seen_cnames = std::collections::HashSet::new();
    let mut seen_types = std::collections::HashSet::new();
    for answer in answers {
        if seen_types.insert(answer.rtype.as_str()) {
            types.push(answer.rtype.as_str());
        }
        match answer.rtype.as_str() {
            "A" | "AAAA" if seen_ips.insert(answer.data.as_str()) => ips.push(answer.data.as_str()),
            "CNAME" if seen_cnames.insert(answer.data.as_str()) => {
                cnames.push(answer.data.as_str())
            }
            _ => {}
        }
    }
    (ips, cnames, types)
}

struct LimitedMessage {
    bytes: Vec<u8>,
}

impl std::io::Write for LimitedMessage {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.bytes.len().saturating_add(bytes.len()) > MAX_EVENT_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "audit event exceeds byte limit",
            ));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn frame(
    value: &serde_json::Value,
    time: SystemTime,
    identity: &Identity,
    cee: bool,
) -> std::io::Result<Vec<u8>> {
    let mut message = LimitedMessage { bytes: Vec::new() };
    std::io::Write::write_all(&mut message, identity.header(time, cee).as_bytes())?;
    serde_json::to_writer(&mut message, value).map_err(std::io::Error::other)?;
    let prefix = format!("{} ", message.bytes.len());
    let mut bytes = Vec::with_capacity(prefix.len() + message.bytes.len());
    bytes.extend_from_slice(prefix.as_bytes());
    bytes.extend_from_slice(&message.bytes);
    Ok(bytes)
}

#[cfg(test)]
pub(crate) mod tests;
