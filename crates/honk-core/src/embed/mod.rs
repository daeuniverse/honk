//! In-process management and a reversible, externally owned bare-IP tunnel. No HTTP listener is bound.
mod live;
mod logging;
mod tunnel;
mod types;
pub use crate::control::{AppAction, AppRoutingMode, AppRoutingPolicy, UidResolver};
use crate::native_api::{
    self, ApiError, ConnectionTrackingGuard, ErrorCode,
    store::{DatabaseStartup, DbStore, startup::EmbeddedStartup},
};
use axum::{
    Json, Router,
    extract::{Request, State},
    http::{Method, StatusCode},
    response::{IntoResponse, Response},
};
use honk_outbound::{
    bootstrap,
    util::{ProtectPolicy, set_protect_policy},
};
pub use honk_outbound::{bootstrap::NetworkResolver, proxy::SocketPurpose};
use live::Live;
use logging::Binding;
use std::{
    net::SocketAddr,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    },
};
use tokio::sync::{Mutex, watch};
use tower::ServiceExt;
pub use types::*;
#[cfg(test)]
mod tests;

static OPEN: AtomicBool = AtomicBool::new(false);
struct ProcessLease;
impl ProcessLease {
    fn acquire() -> Result<Self, EmbedStartError> {
        OPEN.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| Self)
            .map_err(|_| {
                EmbedStartError::internal("another embedded engine owns process network state")
            })
    }
}
impl Drop for ProcessLease {
    fn drop(&mut self) {
        bootstrap::set_node_host_resolver(None);
        bootstrap::set_ech_resolver(None);
        bootstrap::set_global(None);
        bootstrap::set_fallback_resolvers(Vec::new());
        set_protect_policy(ProtectPolicy::Inactive);
        ProtectPolicy::set_engine_resolver(None);
        OPEN.store(false, Ordering::Release);
    }
}

enum Mode {
    Recovery(Arc<DbStore>, EmbedStartError),
    Live(Box<Live>),
    Closed,
}
struct Life {
    mode: Mode,
    logging: Option<Binding>,
    options: EmbedOptions,
    lease: Option<ProcessLease>,
}
pub(super) const STATE_STANDBY: u8 = 0;
pub(super) const STATE_RUNNING: u8 = 1;
pub(super) const STATE_FAILED: u8 = 2;
pub(super) const STATE_RECOVERY: u8 = 3;
pub(super) const STATE_CLOSED: u8 = 4;

struct Inner {
    life: Mutex<Life>,
    // Orders start, stop and terminal close while an exit-IP drain runs outside `life`.
    capture_transition: Mutex<()>,
    // Serializes hot AppRouting policy swaps independently of `capture_transition`.
    app_policy_swap: Mutex<()>,
    tunnel_stop: watch::Sender<u64>,
    main: tokio::runtime::Handle,
    live: parking_lot::RwLock<Option<Router>>,
    tracker: Arc<crate::connection_tracker::ConnectionTracker>,
    tunnel: Arc<TunnelEvents>,
}
struct TunnelEvents {
    state: watch::Sender<TunnelState>,
    state_tag: AtomicU8,
    epoch: AtomicU64,
    #[cfg(test)]
    panic_worker: AtomicBool,
}

impl TunnelEvents {
    fn activate(&self) -> u64 {
        let epoch = self
            .epoch
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .expect("tunnel epoch exhausted")
            + 1;
        self.state_tag.store(STATE_RUNNING, Ordering::Release);
        self.state.send_replace(TunnelState::Running { epoch });
        epoch
    }

    pub(super) fn set_state_tag(&self, tag: u8) {
        self.state_tag.store(tag, Ordering::Release);
    }

    fn state_str(&self) -> &'static str {
        match self.state_tag.load(Ordering::Acquire) {
            STATE_STANDBY => "standby",
            STATE_RUNNING => "running",
            STATE_FAILED => "failed",
            STATE_RECOVERY => "recovery",
            _ => "closed",
        }
    }
}

/// Host-facing handle. A router kept by the host becomes unavailable after shutdown.
pub struct EmbeddedEngine {
    inner: Arc<Inner>,
}

fn unavailable() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        ErrorCode::TemporarilyUnavailable,
        "Embedded control plane is not available",
        None,
    )
}
fn invalid() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        ErrorCode::InvalidRequest,
        "Invalid revision request",
        None,
    )
}
impl Inner {
    async fn close(&self) -> anyhow::Result<()> {
        self.tunnel_stop.send_modify(|n| *n = n.wrapping_add(1));
        let _transition = self.capture_transition.lock().await;
        self.tunnel_stop.send_modify(|n| *n = n.wrapping_add(1));
        let mut life = self.life.lock().await;
        self.tunnel.set_state_tag(STATE_CLOSED);
        self.tunnel.state.send_replace(TunnelState::Idle);
        self.live.write().take();
        let mode = std::mem::replace(&mut life.mode, Mode::Closed);
        let logging = life.logging.take();
        let lease = life.lease.take();
        drop(life);
        let result = match mode {
            Mode::Live(l) => l.shutdown().await,
            _ => Ok(()),
        };
        drop(logging);
        drop(lease);
        result
    }
    async fn route(self: Arc<Self>, request: Request) -> Response {
        let live = self.live.read().clone();
        if let Some(router) = live {
            return router.oneshot(request).await.unwrap();
        }
        let weak = Arc::downgrade(&self);
        let recovery =
            Router::new()
                .fallback(recovery)
                .with_state(weak)
                .layer(axum::middleware::from_fn(
                    native_api::security::in_process_boundary,
                ));
        recovery.oneshot(request).await.unwrap()
    }
}
async fn recovery(
    State(inner): State<Weak<Inner>>,
    request: Request,
) -> Result<Response, ApiError> {
    let inner = inner.upgrade().ok_or_else(unavailable)?;
    let mut life = inner.life.lock().await;
    let store = match &life.mode {
        Mode::Recovery(store, _) => store.clone(),
        Mode::Live(live) => {
            let router = live.router.clone();
            drop(life);
            return Ok(router.oneshot(request).await.unwrap());
        }
        Mode::Closed => return Err(unavailable()),
    };
    if request.uri().query().is_some() {
        return Err(invalid());
    }
    const REVISIONS: &str = "/api/v1/x-honk/config/revisions";
    match (request.method().clone(), request.uri().path()) {
        (Method::GET, "/api/v1/runtime") => {
            drop(life);
            Ok(Json(serde_json::json!({"lifecycle":"recovery"})).into_response())
        }
        (Method::GET, REVISIONS) => {
            drop(life);
            Ok(Json(
                tokio::task::spawn_blocking(move || native_api::config::recovery_rows(&store))
                    .await
                    .map_err(|_| unavailable())?
                    .map_err(|_| unavailable())?,
            )
            .into_response())
        }
        (Method::POST, native_api::nodes_preview::PATH) => {
            let secrets =
                native_api::secrets::ListenerSecrets::empty().with_all(&store.listener_secrets());
            drop(life);
            native_api::nodes_preview::serve(request, &secrets).await
        }
        (Method::POST, "/api/v1/config/validate") => {
            let data_dir = life.options.data_dir.clone();
            drop(life);
            native_api::config::recovery_validate(store, data_dir, request).await
        }
        (Method::POST, path) => {
            let Some(number) = path
                .strip_prefix(REVISIONS)
                .and_then(|p| p.strip_prefix('/'))
                .and_then(|p| p.strip_suffix("/activate"))
                .and_then(|n| n.parse::<i64>().ok())
            else {
                return Err(unavailable());
            };
            let key =
                native_api::config::request_header(&request, "idempotency-key")?.map(str::to_owned);
            native_api::operations::validate_idempotency_key(key.as_deref())?;
            let condition = native_api::config::IfMatch::from_request(&request)?;
            if axum::body::HttpBody::size_hint(request.body()).upper() != Some(0) {
                native_api::config::json_type(&request)?;
            }
            let body = native_api::body::buffered(request.into_body()).await;
            native_api::body::no_inputs(&body, invalid)?;
            let dir = life.options.data_dir.clone();
            let db = store.clone();
            let (startup, notices, expected) =
                tokio::task::spawn_blocking(move || -> Result<_, ApiError> {
                    let expected = db.head().map_err(|_| unavailable())?;
                    if let Some(condition) = condition {
                        condition.check_head(expected)?;
                    }
                    let mut notices = vec![];
                    let startup =
                        DatabaseStartup::embedded_revision(&db, number, &dir, &mut notices)
                            .map_err(|e| native_api::config::revision_error(e, &notices))?
                            .ok_or_else(native_api::config::not_found)?;
                    Ok((startup, notices, expected))
                })
                .await
                .map_err(|_| unavailable())??;
            let live = Live::new(startup, notices, &life.options, inner.tracker.clone())
                .await
                .map_err(|_| unavailable())?;
            let operation = live.state.observation.operations.clone();
            let reservation = match operation.reserve(
                "control",
                "POST",
                &format!("{REVISIONS}/{number}/activate"),
                key.as_deref(),
                &body,
                native_api::operations::OperationKind::Reload,
            ) {
                Ok(r) => r,
                Err(e) => {
                    let _ = live.shutdown().await;
                    return Err(e);
                }
            };
            let restored =
                tokio::task::spawn_blocking(move || store.restore_head(expected, number))
                    .await
                    .map_err(|_| unavailable())
                    .and_then(|result| {
                        result.map_err(|e| match e {
                            native_api::store::db::StoreError::HeadChanged => {
                                native_api::config::stale()
                            }
                            native_api::store::db::StoreError::NotFound => {
                                native_api::config::not_found()
                            }
                            _ => unavailable(),
                        })
                    });
            if let Err(error) = restored {
                let _ = live.shutdown().await;
                return Err(error);
            }
            operation.accept(&reservation.id);
            operation.running(&reservation.id);
            operation.succeed(
                &reservation.id,
                native_api::operations::OperationResult::Reload {
                    active_generation_id: None,
                    datapath_generation_id: None,
                },
            );
            life.logging
                .as_mut()
                .unwrap()
                .attach(&live.state.observation.logs);
            *inner.live.write() = Some(live.router.clone());
            life.mode = Mode::Live(Box::new(live));
            inner.tunnel.set_state_tag(STATE_STANDBY);
            Ok(reservation.admission().await?.into_response())
        }
        _ => Err(unavailable()),
    }
}
impl EmbeddedEngine {
    pub async fn open(options: EmbedOptions) -> Result<Self, EmbedStartError> {
        let main = tokio::runtime::Handle::try_current()
            .map_err(|_| EmbedStartError::internal("Tokio runtime required"))?;
        let owner = main.clone();
        main.spawn(async move { Self::open_on(options, owner).await })
            .await
            .map_err(|_| EmbedStartError::internal("embedded startup task failed"))?
    }
    async fn open_on(
        mut options: EmbedOptions,
        main: tokio::runtime::Handle,
    ) -> Result<Self, EmbedStartError> {
        for timeout in [options.udp_unreplied_timeout, options.udp_replied_timeout] {
            if timeout.is_zero()
                || timeout.as_nanos() > i64::MAX as u128
                || std::time::Instant::now().checked_add(timeout).is_none()
            {
                return Err(EmbedStartError::ConfigInvalid {
                    revision: None,
                    summary: "UDP reply-idle timeouts must be positive and representable".into(),
                    diagnostics: Vec::new(),
                });
            }
        }
        let lease = ProcessLease::acquire()?;
        // Install before any startup subscription work. The lease owns rollback.
        ProtectPolicy::set_engine_resolver(options.network_resolver.take());
        let (mut options, db, notices) = tokio::task::spawn_blocking(move || {
            options.canonicalize_paths().map_err(|_| {
                EmbedStartError::internal("cannot resolve the embedded configuration paths")
            })?;
            honk_config::paths::set_data_dir(&options.data_dir)
                .map_err(|_| EmbedStartError::internal("process data directory is already set"))?;
            bootstrap::set_fallback_resolvers(options.fallback_dns.clone());
            let mut notices = Vec::new();
            let db = DatabaseStartup::open_embedded(
                &options.initial_config,
                &options.data_dir,
                &mut notices,
            )
            .map_err(|e| EmbedStartError::startup(&e, None, &notices))?;
            Ok::<_, EmbedStartError>((options, db, notices))
        })
        .await
        .map_err(|_| EmbedStartError::internal("database startup cancelled"))??;
        let level = match &db {
            EmbeddedStartup::Ready(s) => s.config.global.log_level.as_str(),
            EmbeddedStartup::Recovery(..) => "info",
        };
        let mut logging = Binding::open(std::mem::take(&mut options.logging), level)
            .map_err(|_| EmbedStartError::internal("cannot initialize embedded logging"))?;
        let tracker = Arc::new(crate::connection_tracker::ConnectionTracker::new());
        let (mode, live) = match db {
            EmbeddedStartup::Ready(startup) => {
                let live = Live::new(*startup, notices, &options, tracker.clone())
                    .await
                    .map_err(|e| EmbedStartError::startup(&e, None, &[]))?;
                logging.attach(&live.state.observation.logs);
                let router = live.router.clone();
                (Mode::Live(Box::new(live)), Some(router))
            }
            EmbeddedStartup::Recovery(store, error) => (Mode::Recovery(store, error), None),
        };
        let initial_state = if matches!(mode, Mode::Live(_)) {
            STATE_STANDBY
        } else {
            STATE_RECOVERY
        };
        Ok(Self {
            inner: Arc::new(Inner {
                capture_transition: Mutex::new(()),
                app_policy_swap: Mutex::new(()),
                tunnel_stop: watch::channel(0).0,
                life: Mutex::new(Life {
                    mode,
                    logging: Some(logging),
                    options,
                    lease: Some(lease),
                }),
                main,
                live: parking_lot::RwLock::new(live),
                tracker,
                tunnel: Arc::new(TunnelEvents {
                    state: watch::channel(TunnelState::Idle).0,
                    state_tag: AtomicU8::new(initial_state),
                    epoch: AtomicU64::new(0),
                    #[cfg(test)]
                    panic_worker: AtomicBool::new(false),
                }),
            }),
        })
    }
    pub fn api_router(&self) -> Router {
        let inner = Arc::downgrade(&self.inner);
        Router::new().fallback(move |request: Request| {
            let inner = inner.clone();
            async move {
                let Some(inner) = inner.upgrade() else {
                    return unavailable().into_response();
                };
                let main = inner.main.clone();
                let cancel_on_drop = request.uri().path() == native_api::exit_ip::PATH;
                let job = main.spawn(inner.route(request));
                let _cancel = cancel_on_drop.then(|| CancelRequest(job.abort_handle()));
                job.await.unwrap_or_else(|_| unavailable().into_response())
            }
        })
    }
    /// The latest state remains observable even if this subscriber missed the exit itself.
    pub fn subscribe_tunnel_state(&self) -> watch::Receiver<TunnelState> {
        self.inner.tunnel.state.subscribe()
    }

    /// A read-only, plane-lifetime snapshot, unavailable in recovery or after shutdown.
    pub async fn tcp_admission(&self) -> Option<crate::stats::TcpAdmissionSnapshot> {
        match &self.inner.life.lock().await.mode {
            Mode::Live(l) => l.state.tcp_admission(),
            Mode::Recovery(..) | Mode::Closed => None,
        }
    }

    pub async fn state(&self) -> &'static str {
        self.inner.tunnel.state_str()
    }
    pub async fn start_tunnel(&self, cfg: TunnelConfig) -> Result<(), EmbedStartError> {
        let inner = self.inner.clone();
        self.inner
            .main
            .spawn(async move {
                let _transition = inner.capture_transition.lock().await;
                match &mut inner.life.lock().await.mode {
                    Mode::Live(l) => l.start(cfg, inner.tunnel.clone()).await,
                    Mode::Recovery(_, e) => Err(e.clone()),
                    Mode::Closed => Err(EmbedStartError::internal("engine is closed")),
                }
            })
            .await
            .map_err(|_| EmbedStartError::internal("tunnel startup task failed"))?
    }
    pub async fn stop_tunnel(&self) -> anyhow::Result<()> {
        let inner = self.inner.clone();
        self.inner
            .main
            .spawn(async move {
                let _transition = inner.capture_transition.lock().await;
                let (state, running) = match &inner.life.lock().await.mode {
                    Mode::Live(l) => (Arc::clone(&l.state), l.is_running()),
                    Mode::Recovery(..) | Mode::Closed => return Ok(()),
                };
                if running {
                    inner.tunnel_stop.send_modify(|n| *n = n.wrapping_add(1));
                }
                state.observation.exit_ip.cancel_and_drain().await;
                let mut life = inner.life.lock().await;
                let Mode::Live(live) = &mut life.mode else {
                    unreachable!("capture transition holds the live owner")
                };
                if live.is_running() {
                    inner.tunnel_stop.send_modify(|n| *n = n.wrapping_add(1));
                }
                let result = live.stop().await;
                if live.is_standby() {
                    inner.tunnel.state.send_replace(TunnelState::Idle);
                    inner.tunnel.set_state_tag(STATE_STANDBY);
                } else {
                    inner.tunnel.state.send_if_modified(|state| {
                        let TunnelState::Running { epoch } = *state else {
                            return false;
                        };
                        *state = TunnelState::Failed {
                            epoch,
                            reason: "tunnel stop failed".into(),
                            code: TunnelExitCode::WorkerError,
                            os_errno: None,
                        };
                        true
                    });
                    inner.tunnel.set_state_tag(STATE_FAILED);
                }
                state.observation.exit_ip.resume();
                result
            })
            .await?
    }
    pub async fn network_changed(&self, fallback_dns: Vec<SocketAddr>) -> anyhow::Result<()> {
        let inner = self.inner.clone();
        self.inner
            .main
            .spawn(async move {
                let commands = {
                    let mut life = inner.life.lock().await;
                    match &mut life.mode {
                        Mode::Live(l) => {
                            l.update_fallback(fallback_dns);
                            l.commands.clone()
                        }
                        Mode::Recovery(..) => {
                            life.options.fallback_dns = fallback_dns;
                            bootstrap::set_fallback_resolvers(life.options.fallback_dns.clone());
                            honk_outbound::util::advance_network_epoch();
                            return Ok(());
                        }
                        Mode::Closed => anyhow::bail!("engine is closed"),
                    }
                };
                commands.flush().await
            })
            .await?
    }
    /// Installs or, with `None`, clears the UID resolver. An error means that the
    /// installation could not be confirmed; clearing returns `Ok`.
    pub async fn set_uid_resolver(&self, resolver: Option<UidResolver>) -> anyhow::Result<()> {
        let inner = self.inner.clone();
        let install = resolver.is_some();
        let result = self
            .inner
            .main
            .spawn(async move {
                let commands = match &inner.life.lock().await.mode {
                    Mode::Live(l) => l.commands.clone(),
                    Mode::Recovery(..) | Mode::Closed if install => {
                        anyhow::bail!("embedded control plane is unavailable")
                    }
                    Mode::Recovery(..) | Mode::Closed => return Ok(()),
                };
                match commands.uid(resolver).await {
                    Err(error) if !install => {
                        tracing::warn!(parent: &tracing::warn_span!("embedded", %error), stage = "uid_worker", message = "Embedded engine operation failed");
                        Ok(())
                    }
                    result => result,
                }
            })
            .await;
        if install { result? } else { Ok(()) }
    }
    /// Atomically replace the bare TUN policy, or disable it with `None`. Returns the
    /// policy generation after changed owners retire; the capture epoch is unchanged.
    /// Dropping the caller does not interrupt an accepted replacement. A drain error
    /// does not roll back the new policy.
    pub async fn replace_app_routing_policy(
        &self,
        policy: Option<AppRoutingPolicy>,
    ) -> anyhow::Result<u64> {
        let inner = self.inner.clone();
        self.inner
            .main
            .spawn(async move {
                let _swap = inner.app_policy_swap.lock().await;
                // Subscribe before checking `Mode::Live` / reading active flows so a
                // concurrent `stop_tunnel()` or `shutdown()` cannot slip past the watch.
                let stop_rx = inner.tunnel_stop.subscribe();
                anyhow::ensure!(
                    matches!(inner.life.lock().await.mode, Mode::Live(_)),
                    "embedded control plane is unavailable"
                );
                inner
                    .tracker
                    .app_routes
                    .replace(policy, Some(stop_rx))
                    .await
            })
            .await?
    }
    pub fn enable_connection_tracking(&self) -> ConnectionTrackingGuard {
        ConnectionTrackingGuard::new(&self.inner.tracker)
    }
    pub async fn sample_traffic_now(&self) -> anyhow::Result<()> {
        let state = match &self.inner.life.lock().await.mode {
            Mode::Live(l) => l.state.clone(),
            Mode::Recovery(..) | Mode::Closed => anyhow::bail!("traffic is unavailable"),
        };
        state.sample_embedded_traffic_now().await;
        Ok(())
    }

    pub async fn sample_usage_now(&self) -> anyhow::Result<()> {
        let state = match &self.inner.life.lock().await.mode {
            Mode::Live(l) => Arc::clone(&l.state),
            Mode::Recovery(..) | Mode::Closed => anyhow::bail!("usage is unavailable"),
        };
        state.sample_usage_now().await
    }
    pub async fn flush_usage(&self) -> anyhow::Result<()> {
        let state = match &self.inner.life.lock().await.mode {
            Mode::Live(l) => Arc::clone(&l.state),
            Mode::Recovery(..) | Mode::Closed => anyhow::bail!("usage is unavailable"),
        };
        state.flush_usage().await
    }
    pub async fn shutdown(self) -> anyhow::Result<()> {
        let inner = self.inner.clone();
        self.inner
            .main
            .spawn(async move { inner.close().await })
            .await?
    }
}

struct CancelRequest(tokio::task::AbortHandle);
impl Drop for CancelRequest {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Drop for EmbeddedEngine {
    fn drop(&mut self) {
        if self.inner.tunnel.state_tag.load(Ordering::Acquire) == STATE_CLOSED {
            return;
        }
        let owner = self.inner.clone();
        self.inner.main.spawn(async move {
            if let Err(error) = owner.close().await {
                tracing::error!(parent: &tracing::error_span!("embedded", %error), stage = "teardown", message = "Embedded engine operation failed");
            }
        });
    }
}

pub struct EmbeddedRuntime {
    owners: Option<(tokio::runtime::Runtime, EmbeddedEngine)>,
}
impl EmbeddedRuntime {
    pub fn open(options: EmbedOptions) -> Result<Self, EmbedStartError> {
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(EmbedStartError::internal(
                "use EmbeddedEngine::open inside Tokio",
            ));
        }
        let count = |n: usize, default, maximum| if n == 0 { default } else { n.min(maximum) };
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        builder
            .enable_all()
            .worker_threads(count(options.worker_threads, 2, 32))
            .max_blocking_threads(count(options.max_blocking_threads, 16, 128))
            .thread_name("honk-embed");
        if let Some(f) = options.thread_hooks.on_start.clone() {
            builder.on_thread_start(move || f());
        }
        if let Some(f) = options.thread_hooks.on_stop.clone() {
            builder.on_thread_stop(move || f());
        }
        let runtime = builder
            .build()
            .map_err(|_| EmbedStartError::internal("cannot start host runtime"))?;
        let engine = runtime.block_on(EmbeddedEngine::open(options))?;
        Ok(Self {
            owners: Some((runtime, engine)),
        })
    }
    pub fn handle(&self) -> &tokio::runtime::Handle {
        self.owners.as_ref().unwrap().0.handle()
    }
    pub fn engine(&self) -> &EmbeddedEngine {
        &self.owners.as_ref().unwrap().1
    }
    pub fn shutdown(mut self) -> anyhow::Result<()> {
        anyhow::ensure!(
            tokio::runtime::Handle::try_current().is_err(),
            "use the synchronous runtime owner outside Tokio"
        );
        let (runtime, engine) = self.owners.take().unwrap();
        runtime.block_on(engine.shutdown())
    }
}
impl Drop for EmbeddedRuntime {
    fn drop(&mut self) {
        if let Some((runtime, engine)) = self.owners.take() {
            let close = move || {
                if let Err(error) = runtime.block_on(engine.shutdown()) {
                    tracing::error!(parent: &tracing::error_span!("embedded", %error), stage = "runtime_shutdown", message = "Embedded engine operation failed");
                }
            };
            if tokio::runtime::Handle::try_current().is_ok() {
                std::thread::spawn(close);
            } else {
                close();
            }
        }
    }
}
