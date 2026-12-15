//! Structured native logs. Unreviewed messages and fields never reach a formatter.

use std::{
    fmt,
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    },
    time::SystemTime,
};

use axum::{extract::Request, http::StatusCode, response::Response};
use bytes::Bytes;
use parking_lot::RwLock;
use serde_json::{Map, Value, json};
use tracing::{
    Event, Metadata, Subscriber,
    field::{Field, Visit},
};
use tracing_subscriber::{
    EnvFilter, Layer,
    filter::LevelFilter,
    layer::{Context, Filter},
    registry::LookupSpan,
    reload,
};

use super::{
    ApiError, ErrorCode, NativeState, error,
    events::{self, EventHub},
    parse_query, timestamp,
    types::{RequestId, WriteRefusal},
};

pub(super) const MAX_RECORDS: usize = 512;
const WITHHELD: &str = "[message withheld: not audited for native disclosure]";
const LEVELS: [&str; 5] = ["error", "warn", "info", "debug", "trace"];

const DIAL_TARGET: &str = "honk_core::control::connection";
const DIAL_COOLDOWN_NS: u64 = 500_000_000;
static NEXT_DIAL_AUDIT: AtomicU64 = AtomicU64::new(0);

fn dial_audit_at(now: u64, next: &AtomicU64, protocol: &'static str, error: &anyhow::Error) {
    let deadline = next.load(Ordering::Relaxed);
    if now < deadline
        || next
            .compare_exchange(
                deadline,
                now.saturating_add(DIAL_COOLDOWN_NS),
                Ordering::Relaxed,
                Ordering::Relaxed,
            )
            .is_err()
    {
        return;
    }
    let socket = honk_outbound::socket_error::PhysicalSocketError::extract(error.as_ref());
    let reason = if socket.is_some() {
        "os_error"
    } else {
        match error
            .downcast_ref::<std::io::Error>()
            .map(std::io::Error::kind)
        {
            Some(std::io::ErrorKind::TimedOut) => "timeout",
            Some(std::io::ErrorKind::ConnectionRefused) => "refused",
            _ => "dial_failed",
        }
    };
    tracing::debug!(target: DIAL_TARGET, protocol, reason, os_error = socket.map(|s| os_error_code(s.os_error)), message = "Outbound dial failed");
}

pub(crate) fn audit_dial_failure(protocol: &'static str, error: &anyhow::Error) {
    use nix::sys::time::TimeValLike;
    if let Ok(now) = nix::time::clock_gettime(nix::time::ClockId::CLOCK_MONOTONIC) {
        dial_audit_at(
            now.num_nanoseconds() as u64,
            &NEXT_DIAL_AUDIT,
            protocol,
            error,
        );
    }
}

pub(crate) fn os_error_code(error: honk_outbound::socket_error::SocketOsError) -> &'static str {
    use honk_outbound::socket_error::SocketOsError::*;
    match error {
        PermissionDenied => "permission_denied",
        NetworkUnreachable => "network_unreachable",
        HostUnreachable => "host_unreachable",
    }
}

#[derive(serde::Serialize)]
struct LogRecord {
    ts: String,
    level: &'static str,
    target: &'static str,
    message: &'static str,
    fields: Option<Map<String, Value>>,
}

pub(crate) struct LogStore {
    hub: Arc<EventHub>,
    allowed: bool,
    recording: AtomicBool,
    stopped: AtomicBool,
    level: AtomicU8,
    engine: OnceLock<EngineLevel>,
}

impl LogStore {
    pub(crate) fn new(instance_id: String, recording: bool, level: &str) -> Self {
        let hub = Arc::new(EventHub::logs(instance_id));
        hub.set_recording(recording);
        Self {
            hub,
            allowed: recording,
            recording: AtomicBool::new(recording),
            stopped: AtomicBool::new(false),
            level: AtomicU8::new(level_number(level).expect("validated native log level")),
            engine: OnceLock::new(),
        }
    }

    pub(crate) fn attach_engine_level(&self, engine: EngineLevel) {
        if self.engine.set(engine).is_err() {
            tracing::warn!(
                "console and file log filters are already attached; runtime log.level keeps the first pair"
            );
        }
    }

    /// `None` restores the console and file filters honk started with.
    pub(crate) fn set_engine_level(&self, level: Option<&str>) {
        if let Some(engine) = self.engine.get() {
            engine.set(level);
        }
    }

    pub(crate) fn set_limit(&self, limit: usize) {
        self.hub.set_limit(limit);
    }

    pub(crate) fn set_level(&self, level: &str) {
        let level = level_number(level).expect("validated native log level");
        if self.level.swap(level, Ordering::AcqRel) != level {
            tracing::callsite::rebuild_interest_cache();
        }
    }

    pub(crate) fn set_recording(&self, recording: bool) {
        let recording = recording && !self.stopped.load(Ordering::Acquire);
        if self.recording.load(Ordering::Acquire) == recording {
            return;
        }
        if recording && !self.stopped.load(Ordering::Acquire) {
            self.hub.set_recording(true);
            self.recording.store(true, Ordering::Release);
        } else {
            self.recording.store(false, Ordering::Release);
            self.hub.set_recording(false);
        }
        tracing::callsite::rebuild_interest_cache();
    }

    pub(crate) fn shutdown(&self) {
        self.stopped.store(true, Ordering::Release);
        self.recording.store(false, Ordering::Release);
        self.hub.shutdown();
        tracing::callsite::rebuild_interest_cache();
    }

    pub(crate) fn capability(&self) -> Value {
        json!({
            "available": self.allowed && !self.stopped.load(Ordering::Acquire),
            "levels": ["trace", "debug", "info", "warn", "error"],
            "filters": ["level", "target"],
            "retention_seconds": events::RETENTION.as_secs(),
            "min_buffered_records": super::settings::MIN_RECORDS,
            "max_buffered_records": MAX_RECORDS,
        })
    }

    fn accepts(&self, metadata: &Metadata<'_>) -> bool {
        self.recording.load(Ordering::Acquire)
            && !self.stopped.load(Ordering::Acquire)
            && metadata.is_event()
            && !crate::logging::is_quiet_target(metadata.target())
            && severity(metadata.level()) <= self.level.load(Ordering::Acquire)
    }

    fn max_level(&self) -> LevelFilter {
        if !self.recording.load(Ordering::Acquire) || self.stopped.load(Ordering::Acquire) {
            return LevelFilter::OFF;
        }
        match self.level.load(Ordering::Acquire) {
            1 => LevelFilter::ERROR,
            2 => LevelFilter::WARN,
            3 => LevelFilter::INFO,
            4 => LevelFilter::DEBUG,
            _ => LevelFilter::TRACE,
        }
    }

    fn capture(&self, event: &Event<'_>) {
        let epoch = self.hub.capture_epoch();
        let metadata = event.metadata();
        if epoch.is_multiple_of(2) || !self.accepts(metadata) {
            return;
        }
        if metadata.target().is_empty()
            || metadata.target().len() > 256
            || !metadata
                .target()
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_:-.".contains(&byte))
        {
            self.hub.reject_log(epoch);
            return;
        }
        let ts = timestamp(SystemTime::now());
        let mut projection = Projection {
            target: metadata.target(),
            ..Default::default()
        };
        event.record(&mut projection);
        let (message, fields) = projection.finish();
        let level = severity(metadata.level());
        let payload = LogRecord {
            ts,
            level: LEVELS[usize::from(level - 1)],
            target: metadata.target(),
            message,
            fields,
        };
        self.hub.publish_log(
            level,
            metadata.target(),
            Bytes::from(
                serde_json::to_vec(&payload).expect("bounded log projection is serializable"),
            ),
            epoch,
        );
    }

    fn response(self: &Arc<Self>, request: &Request, id: &RequestId) -> Result<Response, ApiError> {
        Ok(events::http::stream_response(self.subscribe(request, id)?))
    }

    #[cfg(test)]
    pub(crate) fn stream_for_test(self: &Arc<Self>) -> Response {
        let request = Request::builder()
            .uri("/api/v1/logs")
            .body(axum::body::Body::empty())
            .unwrap();
        self.response(&request, &RequestId("test".into())).unwrap()
    }

    fn subscribe(
        self: &Arc<Self>,
        request: &Request,
        id: &RequestId,
    ) -> Result<events::Subscription, ApiError> {
        let values = parse_query(request.uri(), &["level", "target"], id)?;
        let level = values.get("level").map_or(Ok(5), |value| {
            level_number(value).ok_or_else(|| invalid(id))
        })?;
        let target = values.get("target").cloned();
        if target.as_ref().is_some_and(|target| {
            target.is_empty() || target.len() > 256 || target.chars().any(char::is_control)
        }) {
            return Err(invalid(id));
        }
        let cursor = events::http::request_cursor(request, id)?;
        let filter = events::Filter::logs(level, target);
        if !self.allowed {
            return Err(error(
                StatusCode::NOT_FOUND,
                ErrorCode::CapabilityNotSupported,
                "Log recording is disabled",
                id,
            ));
        }
        self.hub.subscribe(filter, cursor.as_deref(), id)
    }
}

fn severity(level: &tracing::Level) -> u8 {
    match *level {
        tracing::Level::ERROR => 1,
        tracing::Level::WARN => 2,
        tracing::Level::INFO => 3,
        tracing::Level::DEBUG => 4,
        tracing::Level::TRACE => 5,
    }
}

fn level_number(level: &str) -> Option<u8> {
    match level {
        "error" => Some(1),
        "warn" => Some(2),
        "info" => Some(3),
        "debug" => Some(4),
        "trace" => Some(5),
        _ => None,
    }
}

type Reload = Box<dyn Fn(Option<&str>) + Send + Sync>;

/// The console and file filters, which a runtime `log.level` replaces until
/// the next activation restores the startup filters, `RUST_LOG` included.
#[derive(Default)]
pub(crate) struct EngineLevel {
    reloads: Vec<Reload>,
    current: parking_lot::Mutex<Option<String>>,
}

impl EngineLevel {
    pub(crate) fn push<S: 'static>(
        &mut self,
        handle: reload::Handle<EnvFilter, S>,
        startup: EnvFilter,
    ) {
        let warned = AtomicBool::new(false);
        self.reloads.push(Box::new(move |level| {
            let filter = level.map_or_else(
                || startup.clone(),
                |level| EnvFilter::new(format!("{level},{}", crate::QUIET_LOG_TARGETS)),
            );
            if let Err(error) = handle.reload(filter)
                && !warned.swap(true, Ordering::Relaxed)
            {
                tracing::warn!(%error, "runtime log.level could not replace a console or file log filter");
            }
        }));
    }

    fn set(&self, level: Option<&str>) {
        let mut current = self.current.lock();
        if current.as_deref() == level {
            return;
        }
        *current = level.map(str::to_owned);
        for reload in &self.reloads {
            reload(level);
        }
    }
}

#[derive(Clone)]
pub(crate) struct LogBinding(Arc<RwLock<Weak<LogStore>>>);

impl LogBinding {
    pub(crate) fn bind(&self, store: Weak<LogStore>) {
        *self.0.write() = store;
        tracing::callsite::rebuild_interest_cache();
    }

    fn accepts(&self, metadata: &Metadata<'_>) -> bool {
        self.0
            .read()
            .upgrade()
            .is_some_and(|store| store.accepts(metadata))
    }

    fn max_level(&self) -> LevelFilter {
        self.0
            .read()
            .upgrade()
            .map_or(LevelFilter::OFF, |store| store.max_level())
    }
}

struct CaptureLayer(LogBinding);
struct CaptureFilter(LogBinding);

impl<S: Subscriber> Filter<S> for CaptureFilter {
    fn enabled(&self, metadata: &Metadata<'_>, _: &Context<'_, S>) -> bool {
        self.0.accepts(metadata)
    }

    fn callsite_enabled(
        &self,
        metadata: &'static Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        // Per-layer `enabled` suppresses delivery, not necessarily field evaluation.
        // Binding and settings changes rebuild this cache outside their locks.
        if self.0.accepts(metadata) {
            tracing::subscriber::Interest::always()
        } else {
            tracing::subscriber::Interest::never()
        }
    }

    // A filter without a hint raises the global max level to TRACE, which makes
    // every disabled span elsewhere reach the registry.
    fn max_level_hint(&self) -> Option<LevelFilter> {
        Some(self.0.max_level())
    }
}

impl<S: Subscriber> Layer<S> for CaptureLayer {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        if let Some(store) = self.0.0.read().upgrade() {
            store.capture(event);
        }
    }
}

/// Attach independently of console/Clash filters; bind only after listener initialization.
pub(crate) fn tracing_layer<S>() -> (impl Layer<S>, LogBinding)
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    let binding = LogBinding(Arc::new(RwLock::new(Weak::new())));
    let layer = CaptureLayer(binding.clone()).with_filter(CaptureFilter(binding.clone()));
    (layer, binding)
}

#[derive(Default)]
struct Projection {
    target: &'static str,
    message: Option<&'static str>,
    nodes: Option<u64>,
    tcp: Option<bool>,
    udp: Option<bool>,
    status: Option<u64>,
    reason: Option<WriteRefusal>,
    labels: Map<String, Value>,
    withheld: bool,
}

impl Visit for Projection {
    fn record_debug(&mut self, field: &Field, _: &dyn fmt::Debug) {
        // Only the standalone TUN owner's reviewed cause is deliberately
        // discarded without a flag. Never format it or arbitrary Debug values.
        if field.name() != "message" && (self.target, field.name()) != (TUN_TARGET, "cause") {
            self.withheld = true;
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        match field.name() {
            "message" => self.message = audited_message(value),
            "reason" if self.target == "honk_core::native_api::security" => {
                self.reason = WriteRefusal::parse(value);
                self.withheld |= self.reason.is_none();
            }
            key => {
                if let Some(label) = audit_labels(self.target, key)
                    .iter()
                    .copied()
                    .find(|&s| s == value)
                {
                    self.labels.insert(key.to_owned(), json!(label));
                } else {
                    self.withheld = true;
                }
            }
        }
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        match field.name() {
            "nodes" => self.nodes = Some(value),
            "status" => self.status = Some(value),
            _ => self.withheld = true,
        }
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        match field.name() {
            "tcp" => self.tcp = Some(value),
            "udp" => self.udp = Some(value),
            _ => self.withheld = true,
        }
    }
}

const SUBSCRIPTION_TARGET: &str = "honk_core::subscription::supervisor";
const GEO_TARGET: &str = "honk_core::routing::geo";
const GEO_UPDATE_TARGET: &str = "honk_core::native_api::config::coordinator::geodata";
const RELOAD_TARGET: &str = "honk_core::control::reload::transaction";
const PACKET_TARGET: &str = "honk_core::control::packet_endpoint";
const EMBED_TARGET: &str = "honk_core::embed";
const TUN_TARGET: &str = "honk_core::tun::linux";
const TUNNEL_TARGET: &str = "honk_core::embed::tunnel";

fn audit_labels(target: &str, field: &str) -> &'static [&'static str] {
    match (target, field) {
        (DIAL_TARGET, "protocol") => &["tcp", "udp"],
        (DIAL_TARGET, "reason") => &["timeout", "refused", "os_error", "dial_failed"],
        (DIAL_TARGET | SUBSCRIPTION_TARGET, "os_error") => &[
            "permission_denied",
            "network_unreachable",
            "host_unreachable",
        ],
        (SUBSCRIPTION_TARGET, "code") => &["fetch_failed", "route_unavailable"],
        (SUBSCRIPTION_TARGET, "stage") => &[
            "redirect_downgrade",
            "parse_failed",
            "download_timeout",
            "asset_too_large",
            "resolution_failed",
            "connection_failed",
            "tls_failed",
            "route_blocked",
            "bootstrap_unavailable",
            "http_failed",
            "http_not_found",
            "http_status_rejected",
            "content_encoding_rejected",
            "invalid_source",
        ],
        (GEO_TARGET, "reason") => &[
            "asset_missing",
            "read_failed",
            "invalid_geosite",
            "invalid_geoip",
            "empty_geosite",
            "empty_geoip",
            "invalid_entry",
            "duplicate_geosite",
            "duplicate_geoip",
        ],
        (GEO_UPDATE_TARGET, "diagnostic_code") => &["checksum_failed", "geodata_update_failed"],
        (RELOAD_TARGET, "stage") => &[
            "xdp_policy",
            "tun_policy",
            "embedded_tun_policy",
            "tun_requires_linux",
            "verify_unchanged",
            "build_router",
            "compile_plan",
            "snapshot_connectivity",
            "domain_bitmap_width",
            "open_connectivity",
            "publish_plan",
            "publish_mode",
            "publish_connectivity",
            "restore_connectivity",
            "restore_gateway",
            "verify_gateway",
        ],
        (PACKET_TARGET, "reason") => &[
            "tcp_task_panic",
            "direct_completion_panic",
            "scope_owner_exit",
            "retirement_worker_failed",
        ],
        (EMBED_TARGET, "stage") => &["uid_worker", "teardown", "runtime_shutdown"],
        (TUNNEL_TARGET, "phase") => &["started", "stopped", "failed"],
        (TUNNEL_TARGET, "reason") => &[
            "activated",
            "requested",
            "io_error",
            "endpoint_closed",
            "worker_panic",
            "owner_dropped",
            "cleanup_failed",
        ],
        _ => &[],
    }
}

// Literal messages are safe only at their audited target, with these typed fields.
fn audited_message(message: &str) -> Option<&'static str> {
    match message {
        "native HTTP supervisor failed" => Some("native HTTP supervisor failed"),
        "native HTTP sampler stopped unexpectedly" => {
            Some("native HTTP sampler stopped unexpectedly")
        }
        "native HTTP connection task failed" => Some("native HTTP connection task failed"),
        "native HTTP listener failed" => Some("native HTTP listener failed"),
        "Publishing accepted subscription body" => Some("Publishing accepted subscription body"),
        "Subscription runtime publication applied" => {
            Some("Subscription runtime publication applied")
        }
        "Subscription runtime publication rejected" => {
            Some("Subscription runtime publication rejected")
        }
        "Standalone DNS listener started" => Some("Standalone DNS listener started"),
        "native API listener ready" => Some("native API listener ready"),
        "native HTTP request" => Some("native HTTP request"),
        "Outbound dial failed" => Some("Outbound dial failed"),
        "Subscription refresh failed; keeping active nodes" => {
            Some("Subscription refresh failed; keeping active nodes")
        }
        "Geo asset warning" => Some("Geo asset warning"),
        "Geodata update failed" => Some("Geodata update failed"),
        "Routing reload stage failed" => Some("Routing reload stage failed"),
        "Packet endpoint worker failed" => Some("Packet endpoint worker failed"),
        "Embedded engine operation failed" => Some("Embedded engine operation failed"),
        "TUN owner failed closed" => Some("TUN owner failed closed"),
        "Embedded tunnel state changed" => Some("Embedded tunnel state changed"),
        _ => None,
    }
}

impl Projection {
    fn finish(self) -> (&'static str, Option<Map<String, Value>>) {
        let Some(message) = self.message else {
            return (WITHHELD, None);
        };
        let allowed = match self.target {
            "honk_core::native_api::server" => matches!(
                message,
                "native HTTP supervisor failed"
                    | "native HTTP sampler stopped unexpectedly"
                    | "native HTTP connection task failed"
                    | "native HTTP listener failed"
            ),
            "honk_core::control::runtime" => matches!(
                message,
                "Publishing accepted subscription body"
                    | "Subscription runtime publication applied"
                    | "Subscription runtime publication rejected"
                    | "Standalone DNS listener started"
            ),
            "honk_core" => message == "native API listener ready",
            // Only the refused-write line: other request lines stay withheld.
            "honk_core::native_api::security" => {
                message == "native HTTP request" && self.reason.is_some()
            }
            DIAL_TARGET => message == "Outbound dial failed",
            SUBSCRIPTION_TARGET => message == "Subscription refresh failed; keeping active nodes",
            GEO_TARGET => message == "Geo asset warning",
            GEO_UPDATE_TARGET => message == "Geodata update failed",
            RELOAD_TARGET => {
                message == "Routing reload stage failed" && self.labels.contains_key("stage")
            }
            PACKET_TARGET => {
                message == "Packet endpoint worker failed" && self.labels.contains_key("reason")
            }
            EMBED_TARGET => {
                message == "Embedded engine operation failed" && self.labels.contains_key("stage")
            }
            TUN_TARGET => message == "TUN owner failed closed",
            TUNNEL_TARGET => message == "Embedded tunnel state changed",
            _ => false,
        };
        if !allowed {
            return (WITHHELD, None);
        }
        let mut fields = self.labels;
        if message == "Publishing accepted subscription body"
            && let Some(nodes) = self.nodes
        {
            fields.insert("nodes".into(), json!(nodes));
        }
        if message == "Standalone DNS listener started" {
            if let Some(tcp) = self.tcp {
                fields.insert("tcp".into(), json!(tcp));
            }
            if let Some(udp) = self.udp {
                fields.insert("udp".into(), json!(udp));
            }
        }
        if message == "native HTTP request" {
            if let Some(reason) = self.reason {
                fields.insert("reason".into(), json!(reason.as_str()));
            }
            if let Some(status) = self.status {
                fields.insert("status".into(), json!(status));
            }
        }
        if self.withheld
            || (self.reason.is_some() && message != "native HTTP request")
            || (self.status.is_some() && message != "native HTTP request")
            || (self.nodes.is_some() && message != "Publishing accepted subscription body")
            || ((self.tcp.is_some() || self.udp.is_some())
                && message != "Standalone DNS listener started")
        {
            fields.insert("native_withheld_fields".into(), json!(true));
        }
        (message, Some(fields))
    }
}

fn invalid(id: &RequestId) -> ApiError {
    error(
        StatusCode::BAD_REQUEST,
        ErrorCode::InvalidRequest,
        "Invalid log stream request",
        id,
    )
}

pub(super) async fn serve(
    state: &NativeState,
    request: Request,
    id: &RequestId,
) -> Result<Response, ApiError> {
    if request.method() == axum::http::Method::GET {
        let subscription = state.observation.settings.subscribe(
            &state.observation,
            super::settings::Demand::LOGS,
            || state.observation.logs.subscribe(&request, id),
        )?;
        Ok(events::http::stream_response(subscription))
    } else {
        state.observation.logs.response(&request, id)
    }
}

#[cfg(test)]
pub(crate) mod tests;
