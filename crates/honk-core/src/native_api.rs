//! Independent, opt-in native observation API.

pub(crate) mod auth;
pub(crate) mod body;
pub(crate) mod catalog;
pub(crate) mod config;
mod config_write;
mod connections;
mod datapath;
mod diagnostic_dial;
pub(crate) mod dns;
pub(crate) mod events;
pub(crate) mod exit_ip;
pub(crate) mod flows;
pub(crate) mod geodata;
mod groups;
mod handlers;
mod hashed_asset;
pub(crate) mod logs;
mod management;
mod mode;
pub(crate) mod nodes_preview;
pub(crate) mod observation;
pub(crate) mod offline;
pub(crate) mod operations;
mod pages;
pub(crate) mod probes;
pub(crate) mod providers;
pub(crate) mod routing;
pub(crate) mod secrets;
pub(crate) mod security;
mod server;
mod settings;
mod startup;
pub(crate) mod store;
pub(crate) mod telemetry;
mod types;
mod ui;
mod usage;

pub use server::NativeServer;
pub(crate) use startup::DaemonSurface;
#[cfg(test)]
pub(crate) use startup::NativeRuntime;
pub use types::{ApiError, ErrorCode};

use crate::json::MAX_SAFE_UINT;

use std::collections::{BinaryHeap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use axum::extract::{Extension, Query, Request, State};
use axum::http::{StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
#[cfg(any(test, all(feature = "embedded", packet_datapath)))]
use honk_config::Config;
use honk_config::experimental::NativeApiConfig;
use tokio::sync::{RwLock, watch};

use crate::connection_tracker::{ConnectionEntry, ConnectionTracker};
use crate::control::{ControlPlane, EnginePhase};
use crate::observe::timestamp;
use crate::stats::StatsManager;
use types::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdmissionProfile {
    Daemon,
    #[cfg(all(feature = "embedded", packet_datapath))]
    EmbeddedBareTun,
}

impl AdmissionProfile {
    fn in_process(self) -> bool {
        match self {
            Self::Daemon => false,
            #[cfg(all(feature = "embedded", packet_datapath))]
            Self::EmbeddedBareTun => true,
        }
    }

    fn credentialed(self, settings: &NativeApiConfig) -> bool {
        self.in_process() || settings.credentialed()
    }

    fn can_write(self, settings: &NativeApiConfig) -> bool {
        (self.in_process() || settings.config_write) && self.credentialed(settings)
    }
}

/// Keeps connection tracking and per-rule accounting active for this consumer.
#[must_use = "dropping the guard stops native connection tracking"]
pub struct ConnectionTrackingGuard(Arc<ConnectionTracker>);

impl ConnectionTrackingGuard {
    pub(crate) fn new(tracker: &Arc<ConnectionTracker>) -> Self {
        tracker.enable_native();
        Self(Arc::clone(tracker))
    }
}

impl Drop for ConnectionTrackingGuard {
    fn drop(&mut self) {
        self.0.disable_native();
    }
}

type TrafficBaseline = (Instant, Option<(u64, u64)>);

/// Process-owned handles; constructing a router never starts observers or I/O.
pub struct NativeState {
    settings: NativeApiConfig,
    security: security::Security,
    /// Present only in password mode: the administrator record, the live sessions and login admission.
    pub(crate) auth: Option<Arc<auth::Auth>>,
    /// Stored geodata sources and the update schedule; absent without a state db.
    pub(crate) geodata: Option<Arc<geodata::Sources>>,
    usage: Option<usage::Usage>,
    subscription_db: Option<Arc<crate::state::StateDb>>,
    ui: Option<ui::Ui>,
    instance_id: String,
    started_at: SystemTime,
    started: Instant,
    pub(crate) published: crate::control::PublishedGenerationHandle,
    stats: Arc<StatsManager>,
    dns_baseline: crate::stats::dns::DnsStatsSnapshot,
    dns_counter_since: SystemTime,
    tracker: Arc<ConnectionTracker>,
    pub(crate) observation: Arc<observation::NativeObservation>,
    pub(crate) alive_set: Arc<honk_outbound::alive::AliveDialerSet>,
    dns: crate::dns::DnsService,
    backend: Arc<RwLock<Box<dyn crate::ebpf::PolicyBackend>>>,
    datapath_flags: Arc<std::sync::OnceLock<crate::mode::DatapathFlagsHandle>>,
    shutdown: Arc<crate::control::ShutdownIntent>,
    control_tx: tokio::sync::mpsc::Sender<crate::control::ControlCommand>,
    proxy_registry: Arc<crate::proxy::ProxyRegistry>,
    phase: watch::Receiver<EnginePhase>,
    healthy: Arc<AtomicBool>,
    #[cfg(test)]
    after_generation: parking_lot::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    traffic_baseline: parking_lot::Mutex<Option<TrafficBaseline>>,
    sample: parking_lot::RwLock<Option<TrafficSummary>>,
    cpu_baseline: parking_lot::Mutex<Option<(Instant, Duration)>>,
    cpu_percent: parking_lot::RwLock<Option<f64>>,
}

impl NativeState {
    pub async fn new(
        control: &mut ControlPlane,
        listen: SocketAddr,
        started_at: SystemTime,
        started: Instant,
    ) -> anyhow::Result<Self> {
        let observation = observation::NativeObservation::attach(control).await;
        Self::with_observation(control, observation, listen, started_at, started).await
    }

    pub(crate) async fn with_observation(
        control: &mut ControlPlane,
        observation: Arc<observation::NativeObservation>,
        listen: SocketAddr,
        started_at: SystemTime,
        started: Instant,
    ) -> anyhow::Result<Self> {
        let published = control.published();
        let (settings, geodata_file, clash_secret, data_dir) = {
            let current = published.load();
            let config = &current.config;
            (
                config.experimental.native_api.clone(),
                config.assets.geodata.clone(),
                config.experimental.clash_api.secret.clone(),
                std::path::PathBuf::from(&config.global.data_dir),
            )
        };
        for (api, secret) in [
            ("native_api", &settings.secret),
            ("clash_api", &clash_secret),
        ] {
            if !secret.is_empty() && secret.len() < secrets::MIN_MASKED_SECRET {
                tracing::warn!(
                    api,
                    "listener secret shorter than {} bytes is not masked in native API responses",
                    secrets::MIN_MASKED_SECRET
                );
            }
        }
        let state_db = control.state_db();
        // Password mode needs its record before the listener answers anything.
        let auth = if settings.password_auth {
            let db = state_db.clone();
            Some(Arc::new(
                tokio::task::spawn_blocking(move || {
                    let db = match db {
                        Some(db) => db,
                        None => {
                            Arc::new(crate::state::StateDb::open(&data_dir).map_err(|error| {
                                anyhow::anyhow!(
                                    "native API password login needs the state db: {error}"
                                )
                            })?)
                        }
                    };
                    auth::Auth::open(db).map_err(|error| {
                        anyhow::anyhow!(
                            "native API password login cannot use the state db: {error}"
                        )
                    })
                })
                .await??,
            ))
        } else {
            None
        };
        let subscription_db = state_db.clone();
        if let Some(db) = subscription_db.as_ref()
            && !observation.providers.has_auto_update()
        {
            let flag =
                crate::subscription::SubscriptionSettings::load(Some(Arc::clone(db))).await?;
            observation.providers.init_auto_update(flag);
        }
        let geodata = match state_db.clone() {
            Some(db) => match geodata::Sources::open(db, &settings, &geodata_file) {
                Ok(sources) => Some(Arc::clone(
                    observation.geodata.get_or_init(|| Arc::new(sources)),
                )),
                Err(error @ geodata::SourcesError::ScheduleUnavailable) => return Err(error.into()),
                Err(geodata::SourcesError::Storage(error)) => {
                    tracing::warn!(
                        %error,
                        "geodata settings cannot be stored; geodata sources are not configurable"
                    );
                    None
                }
            },
            None => None,
        };
        let cache = match (state_db, control.cache_db()) {
            (Some(_), Some(cache)) => Some(cache),
            (Some(db), None) => {
                match tokio::task::spawn_blocking(move || crate::state::cache::CacheDb::open(db))
                    .await?
                {
                    Ok(cache) => Some(Arc::new(cache)),
                    Err(error) => {
                        tracing::warn!(%error, "traffic usage storage is unavailable");
                        None
                    }
                }
            }
            (None, _) => None,
        };
        let stats = control.stats_handle();
        let usage = cache.map(|db| {
            usage::Usage::new(
                db,
                stats.traffic_totals(),
                stats.connection_totals(),
                chrono::Utc::now().timestamp(),
                Instant::now(),
            )
        });
        observation.telemetry.discover().await;
        let phase = control.observe_phase();
        observation.configuration.attach_phase(phase.clone());
        Ok(Self {
            security: security::Security::new(&settings, listen),
            auth,
            geodata,
            subscription_db,
            usage,
            ui: ui::load(&settings.ui).await?,
            settings,
            instance_id: observation.core.instance_id().to_owned(),
            observation,
            alive_set: control.alive_set(),
            dns: control.dns_service(),
            backend: control.policy_backend_handle(),
            datapath_flags: Arc::clone(&control.datapath_flags),
            shutdown: control.shutdown_intent(),
            control_tx: control.command_sender(),
            proxy_registry: control.proxy_registry(),
            started_at,
            started,
            published,
            dns_counter_since: SystemTime::now(),
            dns_baseline: crate::stats::dns::dns_snapshot(),
            stats,
            tracker: control.connection_tracker(),
            phase,
            #[cfg(test)]
            after_generation: parking_lot::Mutex::new(None),
            healthy: control.datapath_health_handle(),
            traffic_baseline: Default::default(),
            sample: parking_lot::RwLock::new(None),
            cpu_baseline: parking_lot::Mutex::new(None),
            cpu_percent: parking_lot::RwLock::new(None),
        })
    }

    #[cfg(all(feature = "embedded", packet_datapath))]
    pub(crate) async fn active_config(&self) -> Arc<Config> {
        self.published.load().config.clone()
    }

    /// Enable tracking without starting an HTTP listener. Each caller owns an independent guard.
    pub fn enable_connection_tracking(&self) -> ConnectionTrackingGuard {
        ConnectionTrackingGuard::new(&self.tracker)
    }

    /// Update the visible counters, process-local history and process CPU without sampling storage.
    /// An embedder without the HTTP listener has no sampler tick, so this is its only CPU sample.
    pub fn sample_traffic_now(&self) {
        self.sample_visible_traffic();
    }

    fn sample_visible_traffic(&self) -> TrafficBaseline {
        let sample = self.capture_traffic();
        self.sample_cpu(sample.0);
        sample
    }

    #[cfg(all(feature = "embedded", packet_datapath))]
    pub(crate) async fn sample_embedded_traffic_now(&self) {
        let (at, bytes) = self.sample_visible_traffic();
        if let Some(usage) = &self.usage {
            usage
                .record_unflushed(
                    bytes,
                    self.stats.connection_totals(),
                    chrono::Utc::now().timestamp(),
                    at,
                )
                .await;
        }
    }

    /// Process CPU since the previous sample; unknown until two samples exist.
    fn sample_cpu(&self, now: Instant) {
        let cpu = server::process_cpu_time().map(|time| (now, time));
        let mut previous = self.cpu_baseline.lock();
        *self.cpu_percent.write() = previous
            .zip(cpu)
            .and_then(|(old, new)| server::cpu_percent(old, new));
        *previous = cpu;
    }

    fn capture_traffic(&self) -> TrafficBaseline {
        let mut previous = self.traffic_baseline.lock();
        self.observation.settings.maintain(&self.observation);
        self.observation
            .core
            .flows
            .maintain(std::time::Instant::now());
        let now = tokio::time::Instant::now().into_std();
        let at = SystemTime::now();
        let totals = self.stats.traffic_totals();
        let rates = previous.replace((now, totals)).and_then(|(instant, old)| {
            let elapsed = now.checked_duration_since(instant)?;
            let rate = |bytes: u64| {
                u64::try_from((u128::from(bytes) * 1_000_000_000).checked_div(elapsed.as_nanos())?)
                    .ok()
            };
            let (old_up, old_down) = old?;
            let (up, down) = totals?;
            Some(TrafficRates {
                window_seconds: elapsed.as_secs_f64(),
                upload_bytes_per_second: Some(rate(up.checked_sub(old_up)?)?),
                download_bytes_per_second: Some(rate(down.checked_sub(old_down)?)?),
            })
        });
        let (mut tcp, mut udp) = (0, 0);
        self.tracker.visit(|entry| match entry.network {
            "tcp" => tcp += 1,
            "udp" => udp += 1,
            _ => {}
        });
        let sample = TrafficSummary {
            scope: "visible",
            observed_by: "userspace",
            counter_since: Some(timestamp(self.stats.counter_since())),
            sampled_at: Some(timestamp(at)),
            connections: TrafficConnections {
                tcp: Some(tcp),
                udp: Some(udp),
                total: Some(tcp + udp),
            },
            bytes: TrafficBytes {
                upload: totals.map(|v| v.0.to_string()),
                download: totals.map(|v| v.1.to_string()),
            },
            rates,
        };
        self.observation
            .telemetry
            .record_traffic_sample(&sample, at, now);
        *self.sample.write() = Some(sample);
        (now, totals)
    }

    /// Account durable hourly usage independently of the visible traffic sampling cadence.
    pub async fn sample_usage_now(&self) -> anyhow::Result<()> {
        if let Some(usage) = &self.usage {
            let at = Instant::now();
            usage
                .sample(
                    self.stats.traffic_totals(),
                    self.stats.connection_totals(),
                    chrono::Utc::now().timestamp(),
                    at,
                )
                .await?;
        }
        Ok(())
    }

    /// Capture the last delta and wait for the cache writer's commit acknowledgement.
    pub async fn flush_usage(&self) -> anyhow::Result<()> {
        if let Some(usage) = &self.usage {
            let at = Instant::now();
            usage
                .flush(
                    self.stats.traffic_totals(),
                    self.stats.connection_totals(),
                    chrono::Utc::now().timestamp(),
                    at,
                )
                .await?;
        }
        Ok(())
    }

    /// Who owns the operations this listener's callers start: the administrator when a credential protects the
    /// listener, the anonymous loopback caller otherwise. Sessions are not principals: an operation survives logout.
    pub(crate) fn principal(&self) -> &'static str {
        self.observation.configuration.principal()
    }

    /// The bearer token a request carries, for the endpoints that need to name a session.
    pub(crate) fn security_bearer<'a>(
        &self,
        request: &'a axum::extract::Request,
    ) -> Option<&'a str> {
        self.security.bearer(request)
    }

    /// The authentication mode this listener runs in, as discovery reports it.
    pub(crate) fn auth_discovery(&self) -> types::AuthDiscovery {
        match &self.auth {
            Some(auth) => types::AuthDiscovery {
                mode: "password",
                setup_required: auth.store.setup_required(),
                anonymous_loopback: false,
            },
            None => types::AuthDiscovery {
                mode: "token",
                setup_required: false,
                anonymous_loopback: self.security.anonymous_loopback(),
            },
        }
    }

    pub(crate) fn require_running(&self) -> Result<(), ApiError> {
        match *self.phase.borrow() {
            phase if phase.serves_management() && self.healthy.load(Ordering::Acquire) => Ok(()),
            _ => Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                ErrorCode::TemporarilyUnavailable,
                "Engine is not ready for this operation",
                None,
            )),
        }
    }
}

/// The peer address of the accepted socket. Never derived from a header: a proxy cannot claim to be private.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Peer(pub(crate) IpAddr);

impl Peer {
    /// Loopback, RFC 1918, RFC 4193 ULA and link-local peers may claim an uninitialized account.
    pub(crate) fn may_set_up(self) -> bool {
        match self.0 {
            IpAddr::V4(ip) => ip.is_loopback() || ip.is_private() || ip.is_link_local(),
            IpAddr::V6(ip) => {
                ip.is_loopback()
                    || (ip.segments()[0] & 0xfe00) == 0xfc00
                    || (ip.segments()[0] & 0xffc0) == 0xfe80
            }
        }
    }
}

/// Local capability; no listener constructs the state or serves this router.
#[cfg(all(feature = "embedded", packet_datapath))]
pub(crate) fn router_in_process(state: Arc<NativeState>) -> Router {
    assert!(state.observation.configuration.profile.in_process());
    handlers::routes()
        .fallback(not_found)
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(&state),
            observation_request,
        ))
        .layer(axum::middleware::from_fn(security::in_process_boundary))
        .with_state(state)
}

pub fn router(state: Arc<NativeState>) -> Router {
    let router = handlers::routes();
    let router = if state.settings.ui.is_empty() {
        router.fallback(not_found)
    } else {
        router.fallback(ui_fallback)
    };
    router
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(&state),
            observation_request,
        ))
        .layer(axum::middleware::from_fn_with_state(
            Arc::clone(&state),
            security::boundary,
        ))
        .with_state(state)
}

async fn observation_request(
    State(state): State<Arc<NativeState>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let get = request.method() == axum::http::Method::GET;
    let path = request.uri().path();
    let demand = if matches!(path, "/api/v1/flows")
        || path
            .strip_prefix("/api/v1/flows/")
            .is_some_and(|id| !id.is_empty() && !id.contains('/'))
    {
        settings::Demand::FLOWS
    } else if path == "/api/v1/dns/log" {
        settings::Demand::DNS_LOG
    } else {
        settings::Demand::NONE
    };
    if get
        && state.observation.configuration.profile.in_process()
        && matches!(path, "/api/v1/runtime/settings" | "/api/v1/dns/log")
    {
        state.observation.settings.maintain(&state.observation);
    }
    let poll = get && demand != settings::Demand::NONE;
    let response = next.run(request).await;
    if poll && response.status().is_success() {
        state.observation.settings.renew(&state.observation, demand);
    }
    response
}

async fn ui_fallback(
    State(state): State<Arc<NativeState>>,
    Extension(id): Extension<RequestId>,
    request: Request,
) -> Response {
    if matches!(request.uri().path(), "/" | "/ui") || request.uri().path().starts_with("/ui/") {
        return state
            .ui
            .as_ref()
            .expect("configured UI was validated at startup")
            .serve(request)
            .await;
    }
    error(
        StatusCode::NOT_FOUND,
        ErrorCode::ResourceNotFound,
        "Resource not found",
        &id,
    )
    .into_response()
}

fn error(status: StatusCode, code: ErrorCode, message: &'static str, id: &RequestId) -> ApiError {
    ApiError::new(status, code, message, Some(id.0.clone()))
}

async fn not_found(Extension(id): Extension<RequestId>) -> Response {
    error(
        StatusCode::NOT_FOUND,
        ErrorCode::ResourceNotFound,
        "Resource not found",
        &id,
    )
    .into_response()
}

fn parse_query(
    uri: &Uri,
    allowed: &[&str],
    id: &RequestId,
) -> Result<HashMap<String, String>, ApiError> {
    let Query(pairs) =
        Query::<Vec<(String, String)>>::try_from_uri(uri).map_err(|_| invalid_query(id))?;
    let mut values = HashMap::with_capacity(pairs.len());
    for (key, value) in pairs {
        if !allowed.contains(&key.as_str()) || values.insert(key, value).is_some() {
            return Err(invalid_query(id));
        }
    }
    Ok(values)
}

fn invalid_query(id: &RequestId) -> ApiError {
    error(
        StatusCode::BAD_REQUEST,
        ErrorCode::InvalidRequest,
        "Invalid query parameters",
        id,
    )
}

fn full_detail(values: &HashMap<String, String>, id: &RequestId) -> Result<bool, ApiError> {
    match values
        .get("detail")
        .map(String::as_str)
        .unwrap_or("summary")
    {
        "summary" => Ok(false),
        "full" => Ok(true),
        _ => Err(invalid_query(id)),
    }
}

async fn runtime(state: &NativeState, uri: &Uri, id: &RequestId) -> Result<Response, ApiError> {
    let query = parse_query(uri, &["detail"], id)?;
    let full = full_detail(&query, id)?;
    let (
        generation,
        mode,
        phase,
        healthy,
        reloading,
        activated_at,
        config_revision,
        last_reload,
        datapath_observation,
        degradations,
    ) = {
        let backend = state.backend.read().await;
        let generation = state.published.load().generation;
        #[cfg(test)]
        {
            let hook = state.after_generation.lock().take();
            if let Some(hook) = hook {
                hook();
            }
        }
        let phase = *state.phase.borrow();
        (
            generation,
            state
                .datapath_flags
                .get()
                .map(|flags| flags.with_mode(crate::mode::ModeState::api_mode)),
            phase,
            state.healthy.load(Ordering::Acquire),
            state.observation.core.reloading(),
            state.observation.core.activated_at(generation),
            state.observation.configuration.sources.revision(),
            state.observation.configuration.last_reload(),
            backend.observe_datapath(),
            state.observation.degradations.snapshot(),
        )
    };
    let lifecycle = match phase {
        EnginePhase::Starting => "starting",
        #[cfg(all(feature = "embedded", packet_datapath))]
        EnginePhase::Standby => "standby",
        EnginePhase::Running if !healthy => "degraded",
        EnginePhase::Running if reloading => "reloading",
        EnginePhase::Running => "running",
        EnginePhase::Draining => "draining",
        EnginePhase::Failed => "failed",
    };
    let traffic = state
        .sample
        .read()
        .clone()
        .unwrap_or_else(|| TrafficSummary {
            scope: "visible",
            observed_by: "userspace",
            counter_since: Some(timestamp(*state.stats.counters.as_ref())),
            sampled_at: None,
            connections: TrafficConnections {
                tcp: None,
                udp: None,
                total: None,
            },
            bytes: TrafficBytes {
                upload: None,
                download: None,
            },
            rates: None,
        });
    Ok(Json(Runtime {
        observed_at: timestamp(SystemTime::now()),
        instance_id: state.instance_id.clone(),
        mode,
        lifecycle: Lifecycle {
            state: lifecycle,
            started_at: Some(timestamp(state.started_at)),
            uptime_seconds: Some(state.started.elapsed().as_secs().to_string()),
        },
        generation: Generation {
            active_id: format!("{}:{generation}", state.instance_id),
            config_revision,
            state: if reloading { "reloading" } else { "active" },
            activated_at: activated_at.map(timestamp),
        },
        datapath: datapath::summary(&datapath_observation, &state.instance_id, healthy),
        traffic,
        process: Process {
            pid: full.then_some(std::process::id()),
            cpu_percent: *state.cpu_percent.read(),
        },
        last_reload,
        degradations: degradations
            .into_iter()
            .map(|entry| Degradation {
                code: entry.issue.code,
                message: entry.issue.message,
                details: match entry.rule {
                    Some(rule) => serde_json::json!({ "reason": entry.issue.reason, "rule": rule }),
                    None => serde_json::json!({ "reason": entry.issue.reason }),
                },
                component: entry.component.id(),
                since: timestamp(entry.since),
            })
            .collect(),
    })
    .into_response())
}

struct Candidate {
    observed: Instant,
    started_at: SystemTime,
    tcp: bool,
    value: Connection,
}
impl PartialEq for Candidate {
    fn eq(&self, other: &Self) -> bool {
        self.observed == other.observed && self.value.id == other.value.id
    }
}
impl Eq for Candidate {}
impl PartialOrd for Candidate {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Candidate {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        other
            .observed
            .cmp(&self.observed)
            .then_with(|| self.value.id.cmp(&other.value.id))
    }
}

fn connection(entry: &ConnectionEntry, full: bool) -> Connection {
    Connection {
        id: entry.id,
        flow_id: entry.has_flow.then_some(entry.id),
        owner_uid: entry.owner_uid(),
        pname: entry.process.clone(),
        state: "active",
        src: full.then(|| entry.source.to_string()),
        src_mac: full.then(|| entry.src_mac.map(crate::routing::mac_string)),
        dst: full.then(|| entry.destination.to_string()),
        domain: full.then(|| entry.domain.clone()),
        outbound: entry.routed_outbound.clone(),
        chain: Vec::new(),
        chain_source: "unknown",
        rule_id: None,
        rule_expression: None,
        rule_source: crate::observe::vocab::RuleSource::Unknown,
        ingress: None,
        domain_source: None,
        started_at: None,
        observed_by: "userspace",
        upload_bytes: Some(entry.upload.load(Ordering::Relaxed).to_string()),
        download_bytes: Some(entry.download.load(Ordering::Relaxed).to_string()),
        upload_bytes_per_second: None,
        download_bytes_per_second: None,
    }
}

fn connections(state: &NativeState, uri: &Uri, id: &RequestId) -> Result<Response, ApiError> {
    let query = parse_query(uri, &["type", "src", "mac", "limit", "detail"], id)?;
    let full = full_detail(&query, id)?;
    let filter = connections::parse_filter(&query, id)?;
    let limit = pages::limit(&query, id)?;
    let mut total_tcp = 0;
    let mut total_udp = 0;
    let mut selected: BinaryHeap<Candidate> = BinaryHeap::with_capacity(limit);
    state.tracker.visit(|entry| {
        let tcp = match entry.network {
            "tcp" => true,
            "udp" => false,
            _ => return,
        };
        if !filter.matches(entry) {
            return;
        }
        if tcp {
            total_tcp += 1;
        } else {
            total_udp += 1;
        }
        if selected.len() == limit {
            let worst = selected.peek().expect("nonzero limit");
            if entry.start_time < worst.observed
                || (entry.start_time == worst.observed && entry.id >= worst.value.id)
            {
                return;
            }
            selected.pop();
        }
        selected.push(Candidate {
            observed: entry.start_time,
            started_at: entry.started_at,
            tcp,
            value: connection(entry, full),
        });
    });
    let truncated = total_tcp + total_udp > selected.len() as u64;
    let mut tcp = Vec::new();
    let mut udp = Vec::new();
    for mut entry in selected.into_sorted_vec() {
        // A tracker guard must be released before reading the flow recorder.
        let value = &mut entry.value;
        let found = value.flow_id.as_ref().and_then(|id| {
            state.observation.core.flows.with_summary(id, |summary| {
                value.chain.clone_from(&summary.chain);
                value.chain_source = summary.chain_source;
                value.rule_id.clone_from(&summary.rule_id);
                value.rule_expression.clone_from(&summary.rule_expression);
                value.rule_source = summary.rule_source;
                value.domain_source = summary.domain_source;
                value.started_at = Some(summary.started_at.clone());
            })
        });
        if found.is_none() {
            value.started_at = Some(timestamp(entry.started_at));
        }
        if entry.tcp {
            tcp.push(entry.value);
        } else {
            udp.push(entry.value);
        }
    }
    let response = ConnectionList {
        observed_at: timestamp(SystemTime::now()),
        instance_id: state.instance_id.clone(),
        visibility: "partial",
        truncated,
        tcp,
        udp,
        total_tcp,
        total_udp,
    };
    Ok(Json(config::administrative_projection(
        state,
        serde_json::json!(response),
    )?)
    .into_response())
}

impl ControlPlane {
    pub(crate) fn degradations_handle(&self) -> Arc<crate::degradations::Degradations> {
        Arc::clone(&self.degradations)
    }
    pub(crate) fn log_files(&self) -> crate::control::LogFiles {
        self.log_files.clone()
    }
    /// The state database, when `init_cache_db` had one.
    pub(crate) fn state_db(&self) -> Option<Arc<crate::state::StateDb>> {
        self.state_db.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::server::sample_traffic;
    use super::*;
    use std::time::Duration;

    pub(crate) fn run_local_schedule_test(name: &str) -> bool {
        let (_, name) = name
            .split_once("::")
            .expect("test module path includes its crate");
        const CHILD: &str = "HONK_LOCAL_SCHEDULE_TEST";
        if std::env::var(CHILD).as_deref() == Ok(name) {
            return false;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, name)
            .env("TZ", "EST5EDT,M3.2.0/2,M11.1.0/2")
            .output()
            .unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        true
    }

    pub(super) async fn state() -> Arc<NativeState> {
        configured_state(Config::default()).await
    }

    pub(super) async fn configured_state(mut config: Config) -> Arc<NativeState> {
        config.global.nfqueue_enable = false;
        config.experimental.native_api.enabled = true;
        config.experimental.native_api.allow_anonymous_loopback = true;
        config.ensure_builtin_nodes();
        let resolver = crate::dns::DnsResolver::new(&config.dns).unwrap();
        let forwarder = resolver.service().resources();
        let mut control = ControlPlane::new_with_dns(
            config,
            Box::new(crate::ebpf::mock::MockEbpfBackend::new()),
            crate::routing::Router::new(&[], "direct").unwrap(),
            Arc::new(crate::proxy::ProxyRegistry::default_resolver().unwrap()),
            forwarder,
        )
        .unwrap();
        let state = NativeState::new(
            &mut control,
            "127.0.0.1:9527".parse().unwrap(),
            SystemTime::now(),
            Instant::now(),
        )
        .await
        .unwrap();
        control.publish_phase(EnginePhase::Running);
        Arc::new(state)
    }

    async fn runtime_body(state: &NativeState) -> serde_json::Value {
        let response = runtime(
            state,
            &"/api/v1/runtime".parse().unwrap(),
            &RequestId("test".into()),
        )
        .await
        .unwrap();
        serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn runtime_reports_reloading_and_activation_time() {
        let state = state().await;
        let idle = runtime_body(&state).await;
        assert_eq!(idle["generation"]["state"], "active");
        let started = idle["generation"]["activated_at"]
            .as_str()
            .expect("startup generation has an activation time")
            .to_owned();
        let reloading = state.observation.core.begin_reload();
        let during = runtime_body(&state).await;
        assert_eq!(during["lifecycle"]["state"], "reloading");
        assert_eq!(during["generation"]["state"], "reloading");
        assert_eq!(during["generation"]["activated_at"], started.as_str());
        drop(reloading);
        {
            let _writer = state.backend.write().await;
            state.published.update_for_test(|g| g.generation = 1);
        }
        let uncommitted = runtime_body(&state).await;
        assert!(uncommitted["generation"]["activated_at"].is_null());
        state
            .observation
            .core
            .committed(state.observation.core.catalog.snapshot(), 0, 1);
        let after = runtime_body(&state).await;
        assert_eq!(after["lifecycle"]["state"], "running");
        assert_eq!(after["generation"]["state"], "active");
        assert!(after["generation"]["activated_at"].as_str().unwrap() >= started.as_str());
    }

    #[tokio::test]
    async fn runtime_lists_degradations_and_announces_changes() {
        use crate::degradations::{Component, Issue};
        let state = state().await;
        state.observation.attach_for_test();
        assert_eq!(
            runtime_body(&state).await["degradations"],
            serde_json::json!([])
        );
        let updates = || {
            state
                .observation
                .events
                .buffered_kinds()
                .into_iter()
                .filter(|kind| *kind == "runtime.updated")
                .count()
        };
        let before = updates();
        state.observation.degradations.set(
            Component::Persistence,
            Issue {
                code: "persistence_unavailable",
                message: "Lost.",
                reason: "unsafe",
            },
        );
        assert_eq!(updates(), before + 1);
        let body = runtime_body(&state).await;
        let entry = &body["degradations"][0];
        assert_eq!(entry["component"], "persistence");
        assert_eq!(entry["code"], "persistence_unavailable");
        assert_eq!(entry["message"], "Lost.");
        assert_eq!(entry["details"]["reason"], "unsafe");
        assert!(chrono::DateTime::parse_from_rfc3339(entry["since"].as_str().unwrap()).is_ok());
        assert_eq!(body["lifecycle"]["state"], "running");
    }

    /// The documented API shape of an interface binding degradation.
    #[cfg(feature = "legacy-tc")]
    #[tokio::test]
    async fn runtime_projects_the_interface_binding_degradation() {
        let state = state().await;
        state.observation.attach_for_test();
        crate::ebpf::interface::status::publish(
            &state.observation.degradations,
            Some(crate::ebpf::interface::status::EntryState::Unsupported),
        );
        let body = runtime_body(&state).await;
        let entry = &body["degradations"][0];
        assert_eq!(entry["component"], "interface_binding");
        assert_eq!(entry["code"], "interface_binding_incomplete");
        assert_eq!(entry["details"]["reason"], "unsupported_type");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn native_snapshot_fences_generation_and_health() {
        let state = state().await;
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        *state.after_generation.lock() = Some(Box::new(move || {
            entered_tx.send(()).unwrap();
            release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        }));
        let read_state = Arc::clone(&state);
        let reader = tokio::spawn(async move { runtime_body(&read_state).await });
        entered_rx.await.unwrap();
        let commit = async {
            let writer = state.backend.write().await;
            state.published.update_for_test(|g| g.generation = 1);
            drop(writer);
            state.healthy.store(false, Ordering::Release);
        };
        tokio::pin!(commit);
        assert!(
            tokio::time::timeout(Duration::from_millis(20), &mut commit)
                .await
                .is_err()
        );
        release_tx.send(()).unwrap();
        let before = reader.await.unwrap();
        commit.await;
        let after = runtime_body(&state).await;
        assert!(
            before["generation"]["active_id"]
                .as_str()
                .unwrap()
                .ends_with(":0")
        );
        assert_eq!(before["lifecycle"]["state"], "running");
        assert!(
            after["generation"]["active_id"]
                .as_str()
                .unwrap()
                .ends_with(":1")
        );
        assert_eq!(after["lifecycle"]["state"], "degraded");
    }

    #[tokio::test(start_paused = true)]
    async fn native_sampler_reset_and_overflow_are_unknown() {
        let state = state().await;
        let tracker = state
            .stats
            .outbound_tracker("first", crate::stats::OutboundKind::Node);
        tracker.tx_bytes.store(100, Ordering::Relaxed);
        let (stop, receiver) = watch::channel(false);
        let sampler = tokio::spawn(sample_traffic(state.clone(), receiver));
        while state.sample.read().is_none() {
            tokio::task::yield_now().await;
        }
        assert!(state.sample.read().as_ref().unwrap().rates.is_none());
        tracker.tx_bytes.store(50, Ordering::Relaxed);
        tokio::time::advance(Duration::from_secs(1)).await;
        while state
            .sample
            .read()
            .as_ref()
            .unwrap()
            .bytes
            .upload
            .as_deref()
            != Some("50")
        {
            tokio::task::yield_now().await;
        }
        assert!(state.sample.read().as_ref().unwrap().rates.is_none());
        state
            .stats
            .record_bytes("second", crate::stats::OutboundKind::Node, u64::MAX, 0);
        tokio::time::advance(Duration::from_secs(1)).await;
        while state.sample.read().as_ref().unwrap().bytes.upload.is_some() {
            tokio::task::yield_now().await;
        }
        assert!(state.sample.read().as_ref().unwrap().rates.is_none());
        stop.send(true).unwrap();
        sampler.await.unwrap();
    }

    #[test]
    fn cpu_percent_is_one_cpu_scaled_and_unknown_without_forward_time() {
        let start = Instant::now();
        let later = start + Duration::from_secs(2);
        let percent = |cpu: u64| {
            super::server::cpu_percent(
                (start, Duration::from_millis(500)),
                (later, Duration::from_millis(cpu)),
            )
        };
        assert_eq!(percent(1_500), Some(50.0));
        assert_eq!(percent(4_500), Some(200.0));
        assert_eq!(percent(500), Some(0.0));
        assert_eq!(percent(499), None);
        let same = (start, Duration::from_secs(1));
        assert_eq!(super::server::cpu_percent(same, same), None);
        assert_eq!(
            super::server::cpu_percent((later, Duration::ZERO), (start, Duration::from_secs(1))),
            None
        );
    }

    #[tokio::test]
    async fn runtime_reports_the_sampled_cpu_percent() {
        let state = state().await;
        assert!(runtime_body(&state).await["process"]["cpu_percent"].is_null());
        *state.cpu_percent.write() = Some(137.5);
        assert_eq!(runtime_body(&state).await["process"]["cpu_percent"], 137.5);
    }

    #[tokio::test(start_paused = true)]
    async fn native_sampler_measures_cpu_after_two_samples() {
        let state = state().await;
        let (stop, receiver) = watch::channel(false);
        let sampler = tokio::spawn(sample_traffic(state.clone(), receiver));
        while state.sample.read().is_none() {
            tokio::task::yield_now().await;
        }
        assert!(state.cpu_percent.read().is_none());
        // A tick writes the sample and cpu_percent without awaiting in between.
        *state.sample.write() = None;
        std::thread::sleep(Duration::from_millis(5));
        tokio::time::advance(Duration::from_secs(1)).await;
        while state.sample.read().is_none() {
            tokio::task::yield_now().await;
        }
        assert!(state.cpu_percent.read().is_some());
        stop.send(true).unwrap();
        sampler.await.unwrap();
    }

    #[tokio::test]
    async fn embedded_sampling_measures_cpu_after_two_samples() {
        let state = state().await;
        state.sample_traffic_now();
        assert!(state.cpu_percent.read().is_none());
        std::thread::sleep(Duration::from_millis(5));
        state.sample_traffic_now();
        assert!(state.cpu_percent.read().is_some());
    }

    #[tokio::test]
    async fn setting_capabilities_report_patch_bounds_not_current_values() {
        let state = state().await;
        let request = axum::http::Request::patch("/api/v1/runtime/settings")
            .header("content-type", "application/json")
            .body(axum::body::Body::from(
                r#"{"flows":{"max_flows":64,"retention_seconds":60}}"#,
            ))
            .unwrap();
        settings::patch(&state, request, &RequestId("test".into()))
            .await
            .unwrap();
        let resources = &types::capabilities(&state).await["resources"];
        let flows = &resources["flows"];
        assert_eq!(flows["min_flows"], 64);
        assert_eq!(flows["max_flows"], 1024);
        assert_eq!(flows["retention_seconds"], 300);
        assert_eq!(resources["logs"]["min_buffered_records"], 64);
        assert_eq!(
            resources["logs"]["filters"],
            serde_json::json!(["level", "target"])
        );
        assert_eq!(resources["dns_log"]["min_records"], 64);
    }

    #[tokio::test]
    async fn flow_capability_scopes_include_dns_intercept_coverage() {
        let state = state().await;
        let flows = &types::capabilities(&state).await["resources"]["flows"];
        assert_eq!(
            flows["scopes"],
            serde_json::json!(["userspace_tcp", "userspace_udp", "dns_intercept"])
        );
    }

    #[tokio::test]
    async fn memory_capability_lists_metrics_before_the_first_sample() {
        let state = state().await;
        let metrics = &types::capabilities(&state).await["resources"]["runtime_memory"]["metrics"];
        assert!(
            metrics
                .as_array()
                .unwrap()
                .contains(&serde_json::json!("process.rss_bytes"))
        );
    }

    #[tokio::test]
    async fn observed_at_uses_the_shared_millisecond_format() {
        let state = state().await;
        let response = settings::get(
            &state,
            &"/api/v1/runtime/settings".parse().unwrap(),
            &RequestId("test".into()),
        )
        .await
        .unwrap();
        let settings: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap();
        for observed in [
            &types::capabilities(&state).await["observed_at"],
            &settings["observed_at"],
        ] {
            let observed = observed.as_str().unwrap();
            let parsed = chrono::DateTime::parse_from_rfc3339(observed).unwrap();
            assert_eq!(observed, timestamp(parsed.into()));
        }
    }
}
