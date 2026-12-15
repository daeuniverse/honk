//! One sampler's bounded, process-local memory and traffic observations.

use std::{
    collections::{HashMap, VecDeque},
    io::Read,
    path::Path,
    time::{Duration, Instant, SystemTime},
};

use axum::{
    Json,
    http::{StatusCode, Uri},
    response::{IntoResponse, Response},
};
use parking_lot::Mutex;
use serde::Serialize;
use serde_json::json;

use super::MAX_SAFE_UINT;
use super::{
    ApiError, ErrorCode, NativeState, error, invalid_query, parse_query, timestamp,
    types::{RequestId, TrafficSummary},
};
use crate::control::resource_budget::{bounded_read, cgroup_limit, process_cgroup, unsigned};

pub(super) const TRAFFIC_RETENTION: Duration = Duration::from_secs(3600);
pub(super) const MEMORY_RETENTION: Duration = Duration::from_secs(600);
const TRAFFIC_CAPACITY: usize = 3600;
const MEMORY_CAPACITY: usize = 600;
pub(super) const MAX_POINTS: usize = 600;

pub(crate) struct Telemetry {
    state: Mutex<Samples>,
}

struct Samples {
    latest: MemoryReading,
    metrics: Vec<&'static str>,
    traffic: Option<VecDeque<Sample<TrafficPoint>>>,
    memory: Option<VecDeque<Sample<MemoryPoint>>>,
}

impl Samples {
    fn learn(&mut self, reading: &MemoryReading) {
        for metric in reading.metrics() {
            if !self.metrics.contains(&metric) {
                self.metrics.push(metric);
            }
        }
    }
}

struct Sample<T> {
    at: SystemTime,
    recorded: Instant,
    value: T,
}

#[derive(Serialize)]
struct TrafficPoint {
    sampled_at: String,
    #[serde(skip)]
    recorder_seconds: Option<f64>,
    #[serde(serialize_with = "decimal_rate")]
    upload_bytes_per_second: Option<u64>,
    #[serde(serialize_with = "decimal_rate")]
    download_bytes_per_second: Option<u64>,
    connections: Option<u64>,
}

pub(super) fn decimal_rate<S: serde::Serializer>(
    value: &Option<u64>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match value {
        Some(bytes) => serializer.collect_str(bytes),
        None => serializer.serialize_none(),
    }
}

#[derive(Serialize)]
struct MemoryPoint {
    sampled_at: String,
    rss_bytes: Option<String>,
    cgroup_current_bytes: Option<String>,
    kernel_ebpf_bytes: Option<String>,
}

#[derive(Default)]
struct MemoryReading {
    rss: Option<u64>,
    cgroup: Option<CgroupReading>,
    ebpf: Option<(u64, SystemTime)>,
}

struct CgroupReading {
    scope: &'static str,
    current: Option<u64>,
    limit: Option<u64>,
    limit_readable: bool,
    events: [Option<u64>; 3],
}

impl Telemetry {
    pub(crate) fn new(record_traffic: bool) -> Self {
        Self {
            state: Mutex::new(Samples {
                latest: MemoryReading::default(),
                metrics: Vec::new(),
                traffic: record_traffic.then(VecDeque::new),
                memory: None,
            }),
        }
    }

    pub(crate) fn record_traffic(&self) -> bool {
        self.state.lock().traffic.is_some()
    }
    pub(super) fn start_memory_history(&self) {
        self.state.lock().memory.get_or_insert_with(VecDeque::new);
    }
    pub(crate) fn record_memory(&self) -> bool {
        self.state.lock().memory.is_some()
    }
    pub(crate) fn metrics(&self) -> Vec<&'static str> {
        self.state.lock().metrics.clone()
    }

    /// Discover readable metrics and seed the current snapshot without adding a history point.
    pub(super) async fn discover(&self) {
        let reading = read_memory(Path::new("/proc/self")).await;
        let mut samples = self.state.lock();
        samples.learn(&reading);
        samples.latest = reading;
    }

    pub(super) async fn refresh_memory(&self) {
        let reading = read_memory(Path::new("/proc/self")).await;
        self.record_memory_sample(reading, SystemTime::now(), Instant::now());
    }

    pub(super) fn record_traffic_sample(
        &self,
        traffic: &TrafficSummary,
        at: SystemTime,
        now: Instant,
    ) {
        let mut samples = self.state.lock();
        if let Some(ring) = &mut samples.traffic {
            let last_interval_secs = ring.back().and_then(|last| {
                now.checked_duration_since(last.recorded)
                    .filter(|span| !span.is_zero())
                    .map(|span| span.as_secs_f64())
                    .or(last.value.recorder_seconds)
            });
            prune(ring, now, TRAFFIC_RETENTION);
            if let Some(sampled_at) = &traffic.sampled_at {
                push(
                    ring,
                    TRAFFIC_CAPACITY,
                    Sample {
                        at,
                        recorded: now,
                        value: TrafficPoint {
                            sampled_at: sampled_at.clone(),
                            recorder_seconds: last_interval_secs,
                            upload_bytes_per_second: traffic
                                .rates
                                .as_ref()
                                .and_then(|rates| rates.upload_bytes_per_second),
                            download_bytes_per_second: traffic
                                .rates
                                .as_ref()
                                .and_then(|rates| rates.download_bytes_per_second),
                            connections: traffic
                                .connections
                                .total
                                .filter(|value| *value <= MAX_SAFE_UINT),
                        },
                    },
                );
            }
        }
    }

    fn record_memory_sample(&self, reading: MemoryReading, at: SystemTime, now: Instant) {
        let mut samples = self.state.lock();
        samples.learn(&reading);
        if let Some(ring) = &mut samples.memory {
            prune(ring, now, MEMORY_RETENTION);
            push(
                ring,
                MEMORY_CAPACITY,
                Sample {
                    at,
                    recorded: now,
                    value: MemoryPoint {
                        sampled_at: timestamp(at),
                        rss_bytes: reading.rss.map(|value| value.to_string()),
                        cgroup_current_bytes: reading
                            .cgroup
                            .as_ref()
                            .and_then(|cgroup| cgroup.current)
                            .map(|value| value.to_string()),
                        kernel_ebpf_bytes: reading.ebpf.map(|(bytes, _)| bytes.to_string()),
                    },
                },
            );
        }
        samples.latest = reading;
    }
}

fn prune<T>(ring: &mut VecDeque<Sample<T>>, now: Instant, retention: Duration) {
    while ring
        .front()
        .is_some_and(|sample| now.saturating_duration_since(sample.recorded) >= retention)
    {
        ring.pop_front();
    }
}

fn push<T>(ring: &mut VecDeque<Sample<T>>, capacity: usize, sample: Sample<T>) {
    if ring.len() == capacity {
        ring.pop_front();
    }
    ring.push_back(sample);
}

fn window_samples<T>(
    ring: &VecDeque<Sample<T>>,
    observed_at: SystemTime,
    window: u64,
    now: Instant,
    retention: Duration,
) -> Vec<&Sample<T>> {
    let start = observed_at
        .checked_sub(Duration::from_secs(window))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let mut selected: Vec<_> = ring
        .iter()
        .filter(|sample| {
            sample.at > start
                && sample.at <= observed_at
                && now.saturating_duration_since(sample.recorded) < retention
        })
        .collect();
    // Wall-clock corrections must not invert the contract's oldest-first order.
    selected.sort_by_key(|sample| sample.at);
    selected
}

fn thin<T>(samples: Vec<&Sample<T>>, max_points: usize) -> (usize, Vec<&T>) {
    let stride = samples.len().div_ceil(max_points).max(1);
    let first = samples.len().saturating_sub(1) % stride;
    let values = samples
        .into_iter()
        .skip(first)
        .step_by(stride)
        .map(|sample| &sample.value)
        .collect();
    (stride, values)
}

fn history_query(uri: &Uri, id: &RequestId, retention: Duration) -> Result<(u64, usize), ApiError> {
    let values = parse_query(uri, &["window_seconds", "max_points"], id)?;
    let number = |name: &str, max: usize| -> Result<usize, ApiError> {
        let Some(value) = values.get(name) else {
            return Ok(max);
        };
        if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(invalid_query(id));
        }
        let value = value.parse::<usize>().map_err(|_| invalid_query(id))?;
        if !(1..=max).contains(&value) {
            return Err(invalid_query(id));
        }
        Ok(value)
    };
    Ok((
        number("window_seconds", retention.as_secs() as usize)? as u64,
        number("max_points", MAX_POINTS)?,
    ))
}

fn disabled(id: &RequestId) -> ApiError {
    error(
        StatusCode::NOT_FOUND,
        ErrorCode::CapabilityNotSupported,
        "History recording is disabled",
        id,
    )
}

pub(super) async fn traffic_history(
    state: &NativeState,
    uri: &Uri,
    id: &RequestId,
) -> Result<Response, ApiError> {
    let samples = state.observation.telemetry.state.lock();
    let ring = samples.traffic.as_ref().ok_or_else(|| disabled(id))?;
    let (window, points) = history_query(uri, id, TRAFFIC_RETENTION)?;
    let value = traffic_window(ring, SystemTime::now(), Instant::now(), window, points);
    drop(samples);
    Ok(Json(value).into_response())
}

fn traffic_window(
    ring: &VecDeque<Sample<TrafficPoint>>,
    observed_at: SystemTime,
    now: Instant,
    window: u64,
    points: usize,
) -> serde_json::Value {
    let samples = window_samples(ring, observed_at, window, now, TRAFFIC_RETENTION);
    let (upload, download) = samples.iter().fold((None, None), |(up, down), sample| {
        (
            up.max(sample.value.upload_bytes_per_second),
            down.max(sample.value.download_bytes_per_second),
        )
    });
    let mut cadence = samples.iter().map(|s| s.recorded);
    let first = cadence.next();
    let period = first
        .and_then(|first| {
            let (low, high) = cadence.fold((first, first), |(low, high), at| {
                (low.min(at), high.max(at))
            });
            (samples.len() > 1 && high > low)
                .then(|| (high - low).as_secs_f64() / (samples.len() - 1) as f64)
        })
        .or_else(|| {
            samples
                .last()
                .and_then(|sample| sample.value.recorder_seconds)
        })
        .or_else(|| ring.back().and_then(|sample| sample.value.recorder_seconds))
        .unwrap_or(1.0);
    let (stride, values) = thin(samples, points);
    // Clock jitter is not a new recorder cadence. Preserve subsecond host intervals.
    let interval = if (period - period.round()).abs() < 0.05 && period >= 0.95 {
        json!(period.round() as u64 * stride as u64)
    } else {
        json!(period * stride as f64)
    };
    json!({"observed_at": timestamp(observed_at), "window_seconds": window, "sampled_every_seconds": interval,
        "peak_upload_bytes_per_second": upload.map(|value| value.to_string()),
        "peak_download_bytes_per_second": download.map(|value| value.to_string()), "samples": values})
}

pub(super) async fn memory_history(
    state: &NativeState,
    uri: &Uri,
    id: &RequestId,
) -> Result<Response, ApiError> {
    let samples = state.observation.telemetry.state.lock();
    let ring = samples.memory.as_ref().ok_or_else(|| disabled(id))?;
    let (window, points) = history_query(uri, id, MEMORY_RETENTION)?;
    let observed_at = SystemTime::now();
    let (stride, values) = thin(
        window_samples(ring, observed_at, window, Instant::now(), MEMORY_RETENTION),
        points,
    );
    let value = json!({"observed_at": timestamp(observed_at), "window_seconds": window, "sampled_every_seconds": stride, "samples": values});
    drop(samples);
    Ok(Json(value).into_response())
}

pub(super) async fn memory(
    state: &NativeState,
    uri: &Uri,
    id: &RequestId,
) -> Result<Response, ApiError> {
    parse_query(uri, &[], id)?;
    if !state.observation.telemetry.record_memory() {
        state.observation.telemetry.refresh_memory().await;
    }
    let samples = state.observation.telemetry.state.lock();
    let reading = &samples.latest;
    let cgroup = reading.cgroup.as_ref().map(|value| json!({
        "scope": value.scope,
        "current_bytes": value.current.map(|value| value.to_string()),
        "limit_bytes": value.limit.map(|value| value.to_string()),
        "events": {"high": value.events[0].map(|value| value.to_string()), "oom": value.events[1].map(|value| value.to_string()), "oom_kill": value.events[2].map(|value| value.to_string())},
    }));
    let kernel = reading
        .ebpf
        .map(|(bytes, at)| json!({"ebpf_bytes": bytes.to_string(), "sampled_at": timestamp(at)}));
    Ok(Json(json!({
        "observed_at": timestamp(SystemTime::now()),
        "process": {"rss_bytes": reading.rss.map(|value| value.to_string())},
        "cgroup": cgroup, "kernel": kernel,
    }))
    .into_response())
}

pub(super) async fn outbounds(
    state: &NativeState,
    uri: &Uri,
    id: &RequestId,
) -> Result<Response, ApiError> {
    parse_query(uri, &[], id)?;
    let rows = state.stats.native_snapshot().into_iter().map(|row| {
        // Unlike cumulative UInt64 fields, active connections are a SafeUInt.
        if row.active_connections > MAX_SAFE_UINT {
            return Err(error(StatusCode::SERVICE_UNAVAILABLE, ErrorCode::TemporarilyUnavailable, "Outbound active counter is not representable", id));
        }
        Ok(json!({
            "name": row.name, "kind": row.kind.as_str(), "active_connections": row.active_connections,
            "total_connections": row.total_connections.to_string(), "upload_bytes": row.upload_bytes.to_string(),
            "download_bytes": row.download_bytes.to_string(), "errors": row.errors.to_string(),
        }))
    }).collect::<Result<Vec<_>, ApiError>>()?;
    let value = super::config::administrative_projection(
        state,
        json!({"observed_at": timestamp(SystemTime::now()), "counter_since": timestamp(*state.stats.counters.as_ref()), "outbounds": rows}),
    )?;
    Ok(Json(value).into_response())
}

impl MemoryReading {
    fn metrics(&self) -> impl Iterator<Item = &'static str> {
        let cgroup = self.cgroup.as_ref();
        [
            self.rss.is_some().then_some("process.rss_bytes"),
            cgroup
                .is_some_and(|group| group.current.is_some())
                .then_some("cgroup.current_bytes"),
            cgroup
                .is_some_and(|group| group.limit_readable)
                .then_some("cgroup.limit_bytes"),
            cgroup
                .is_some_and(|group| group.events[0].is_some())
                .then_some("cgroup.events.high"),
            cgroup
                .is_some_and(|group| group.events[1].is_some())
                .then_some("cgroup.events.oom"),
            cgroup
                .is_some_and(|group| group.events[2].is_some())
                .then_some("cgroup.events.oom_kill"),
            self.ebpf.is_some().then_some("kernel.ebpf_bytes"),
        ]
        .into_iter()
        .flatten()
    }
}

fn rss(status: &str) -> Option<u64> {
    status.lines().find_map(|line| {
        unsigned(line.strip_prefix("VmRSS:")?.trim().strip_suffix(" kB")?)?.checked_mul(1024)
    })
}

fn cgroup_events(contents: &str) -> [Option<u64>; 3] {
    let mut result = [None; 3];
    for (index, name) in ["high", "oom", "oom_kill"].into_iter().enumerate() {
        let mut matching = contents.lines().filter_map(|line| {
            let mut words = line.split_whitespace();
            if words.next()? != name {
                return None;
            }
            let value = words.next().and_then(unsigned);
            Some(if words.next().is_none() { value } else { None })
        });
        result[index] = matching.next().flatten();
        if matching.next().is_some() {
            result[index] = None;
        }
    }
    result
}

/// `service` only when honk is alone in a leaf cgroup, so the cgroup's memory is honk's own.
fn cgroup_scope(directory: &Path) -> &'static str {
    let Ok(file) = std::fs::File::open(directory.join("cgroup.procs")) else {
        return "unknown";
    };
    // A lone PID line fits in 16 bytes; a longer file already lists another process.
    let mut head = Vec::new();
    if file.take(16).read_to_end(&mut head).is_err() || head.is_empty() {
        return "unknown";
    }
    if head != format!("{}\n", std::process::id()).into_bytes() {
        return "shared";
    }
    let Ok(entries) = std::fs::read_dir(directory) else {
        return "unknown";
    };
    for entry in entries {
        let Ok(entry) = entry else { return "unknown" };
        if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            return "shared";
        }
    }
    "service"
}

/// The object an fdinfo describes, as (kind, kernel id), and the memlock it is charged.
fn bpf_object(fdinfo: &str) -> Option<((&'static str, u64), u64)> {
    let field = |name: &str| {
        fdinfo
            .lines()
            .find_map(|line| unsigned(line.strip_prefix(name)?))
    };
    let key = if fdinfo.lines().any(|line| line.starts_with("map_type:")) {
        ("map", field("map_id:")?)
    } else if fdinfo.lines().any(|line| line.starts_with("prog_type:")) {
        ("prog", field("prog_id:")?)
    } else {
        return None;
    };
    Some((key, field("memlock:")?))
}

/// Sums the memlock charged to this process's own BPF maps and programs, once per kernel
/// object however many descriptors reference it; needs no BTF.
fn ebpf_bytes(proc_self: &Path) -> Option<u64> {
    let fdinfo = proc_self.join("fdinfo");
    let objects: HashMap<_, _> = std::fs::read_dir(proc_self.join("fd"))
        .ok()?
        .flatten()
        .filter(|entry| {
            std::fs::read_link(entry.path()).is_ok_and(|target| {
                matches!(
                    target.to_str(),
                    Some("anon_inode:bpf-map" | "anon_inode:bpf-prog")
                )
            })
        })
        .filter_map(|entry| {
            bpf_object(&std::fs::read_to_string(fdinfo.join(entry.file_name())).ok()?)
        })
        .collect();
    objects.into_values().reduce(u64::saturating_add)
}

#[cfg(test)]
pub(crate) static MEMORY_READS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

async fn read_memory(proc_self: &Path) -> MemoryReading {
    let proc_self = proc_self.to_path_buf();
    match tokio::task::spawn_blocking(move || read_memory_sync(&proc_self)).await {
        Ok(reading) => reading,
        Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
        Err(_) => MemoryReading::default(),
    }
}

fn read_memory_sync(proc_self: &Path) -> MemoryReading {
    #[cfg(test)]
    MEMORY_READS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let rss = bounded_read(proc_self.join("status"), 64 * 1024)
        .as_deref()
        .and_then(rss);
    let mut reading = MemoryReading {
        rss,
        cgroup: None,
        ebpf: ebpf_bytes(proc_self).map(|bytes| (bytes, SystemTime::now())),
    };
    let Some((directory, _)) = process_cgroup(proc_self) else {
        return reading;
    };
    let current = bounded_read(directory.join("memory.current"), 128);
    let limit = cgroup_limit(&directory);
    let events = bounded_read(directory.join("memory.events"), 16 * 1024);
    let scope = cgroup_scope(&directory);
    let current = current.as_deref().and_then(unsigned);
    let events = events.as_deref().map(cgroup_events).unwrap_or([None; 3]);
    if current.is_some() || limit.is_some() || events.iter().any(Option::is_some) {
        reading.cgroup = Some(CgroupReading {
            scope,
            current,
            limit: limit.flatten(),
            limit_readable: limit.is_some(),
            events,
        });
    }
    reading
}

#[cfg(test)]
mod tests;
