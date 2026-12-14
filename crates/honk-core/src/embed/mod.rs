//! In-process management and a reversible, externally owned bare-IP tunnel. No HTTP listener is bound.
mod live;
mod logging;
mod tunnel;
mod types;
use crate::{
    control::UidResolver,
    native_api::{
        self, ApiError, ConnectionTrackingGuard, ErrorCode,
        store::{DatabaseStartup, DbStore, startup::EmbeddedStartup},
    },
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
use live::Live;
use logging::Binding;
use std::{
    net::SocketAddr,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::sync::Mutex;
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
        bootstrap::set_global(None);
        bootstrap::set_fallback_resolvers(Vec::new());
        set_protect_policy(ProtectPolicy::Inactive);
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
struct Inner {
    life: Mutex<Life>,
    main: tokio::runtime::Handle,
    live: parking_lot::RwLock<Option<Router>>,
    tracker: Arc<crate::connection_tracker::ConnectionTracker>,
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
fn admission() -> ApiError {
    ApiError::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        ErrorCode::UnsupportedValue,
        "Revision failed embedded admission",
        None,
    )
}
impl Inner {
    async fn close(&self) -> anyhow::Result<()> {
        let mut life = self.life.lock().await;
        self.live.write().take();
        let result = match std::mem::replace(&mut life.mode, Mode::Closed) {
            Mode::Live(l) => l.shutdown().await,
            _ => Ok(()),
        };
        life.logging.take();
        life.lease.take();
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
    let Mode::Recovery(store, _) = &life.mode else {
        return Err(unavailable());
    };
    let store = store.clone();
    if request.uri().query().is_some() {
        return Err(invalid());
    }
    const REVISIONS: &str = "/api/v1/x-honk/config/revisions";
    match (request.method().clone(), request.uri().path()) {
        (Method::GET, "/api/v1/runtime") => {
            Ok(Json(serde_json::json!({"lifecycle":"recovery"})).into_response())
        }
        (Method::GET, REVISIONS) => Ok(Json(
            tokio::task::spawn_blocking(move || native_api::config::recovery_rows(&store))
                .await
                .map_err(|_| unavailable())?
                .map_err(|_| unavailable())?,
        )
        .into_response()),
        (Method::POST, "/api/v1/config/validate") => {
            native_api::config::recovery_validate(store, life.options.data_dir.clone(), request)
                .await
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
            if axum::body::HttpBody::size_hint(request.body()).upper() != Some(0) {
                native_api::config::json_type(&request)?;
            }
            let body = native_api::body::buffered(request.into_body()).await;
            native_api::body::no_inputs(&body, invalid)?;
            let dir = life.options.data_dir.clone();
            let db = store.clone();
            let (startup, notices, expected) =
                tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
                    let expected = db.head()?;
                    let mut notices = vec![];
                    let startup =
                        DatabaseStartup::embedded_revision(&db, number, &dir, &mut notices)?;
                    Ok((startup, notices, expected))
                })
                .await
                .map_err(|_| unavailable())?
                .map_err(|_| admission())?;
            let live = Live::new(startup, notices, &life.options, inner.tracker.clone())
                .await
                .map_err(|_| admission())?;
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
            if !matches!(
                tokio::task::spawn_blocking(move || store.restore_head(expected, number)).await,
                Ok(Ok(()))
            ) {
                let _ = live.shutdown().await;
                return Err(unavailable());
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
        let lease = ProcessLease::acquire()?;
        honk_config::paths::set_data_dir(&options.data_dir)
            .map_err(|_| EmbedStartError::internal("process data directory is already set"))?;
        bootstrap::set_fallback_resolvers(options.fallback_dns.clone());
        let path = options.initial_config.clone();
        let dir = options.data_dir.clone();
        let (db, notices) = tokio::task::spawn_blocking(move || {
            let mut notices = Vec::new();
            let r = DatabaseStartup::open_embedded(&path, &dir, &mut notices);
            (r, notices)
        })
        .await
        .map_err(|_| EmbedStartError::internal("database startup cancelled"))?;
        let db = db.map_err(|e| EmbedStartError::startup(&e, None, &notices))?;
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
        Ok(Self {
            inner: Arc::new(Inner {
                life: Mutex::new(Life {
                    mode,
                    logging: Some(logging),
                    options,
                    lease: Some(lease),
                }),
                main,
                live: parking_lot::RwLock::new(live),
                tracker,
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
                main.spawn(inner.route(request))
                    .await
                    .unwrap_or_else(|_| unavailable().into_response())
            }
        })
    }
    pub async fn state(&self) -> &'static str {
        match &self.inner.life.lock().await.mode {
            Mode::Live(l) => l.phase(),
            Mode::Recovery(..) => "recovery",
            Mode::Closed => "closed",
        }
    }
    pub async fn start_tunnel(&self, cfg: TunnelConfig) -> Result<(), EmbedStartError> {
        let inner = self.inner.clone();
        self.inner
            .main
            .spawn(async move {
                match &mut inner.life.lock().await.mode {
                    Mode::Live(l) => l.start(cfg).await,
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
                match &mut inner.life.lock().await.mode {
                    Mode::Live(l) => l.stop().await,
                    Mode::Recovery(..) | Mode::Closed => Ok(()),
                }
            })
            .await?
    }
    pub async fn network_changed(&self, fallback_dns: Vec<SocketAddr>) -> anyhow::Result<()> {
        let inner = self.inner.clone();
        self.inner
            .main
            .spawn(async move {
                let mut life = inner.life.lock().await;
                match &mut life.mode {
                    Mode::Live(l) => l.network_changed(fallback_dns).await,
                    Mode::Recovery(..) => {
                        life.options.fallback_dns = fallback_dns;
                        bootstrap::set_fallback_resolvers(life.options.fallback_dns.clone());
                        honk_outbound::util::advance_network_epoch();
                        Ok(())
                    }
                    Mode::Closed => anyhow::bail!("engine is closed"),
                }
            })
            .await?
    }
    pub async fn set_uid_resolver(&self, resolver: Option<UidResolver>) {
        let inner = self.inner.clone();
        let _ = self
            .inner
            .main
            .spawn(async move {
                if let Mode::Live(l) = &inner.life.lock().await.mode
                    && let Err(error) = l.uid(resolver).await
                {
                    tracing::warn!(%error,"UID worker unavailable");
                }
            })
            .await;
    }
    pub fn enable_connection_tracking(&self) -> ConnectionTrackingGuard {
        ConnectionTrackingGuard::new(&self.inner.tracker)
    }
    pub async fn sample_usage_now(&self) -> anyhow::Result<()> {
        match &self.inner.life.lock().await.mode {
            Mode::Live(l) => l.state.sample_usage_now().await,
            _ => anyhow::bail!("usage is unavailable"),
        }
    }
    pub async fn flush_usage(&self) -> anyhow::Result<()> {
        match &self.inner.life.lock().await.mode {
            Mode::Live(l) => l.state.flush_usage().await,
            _ => anyhow::bail!("usage is unavailable"),
        }
    }
    pub async fn shutdown(self) -> anyhow::Result<()> {
        let inner = self.inner.clone();
        self.inner
            .main
            .spawn(async move { inner.close().await })
            .await?
    }
}

impl Drop for EmbeddedEngine {
    fn drop(&mut self) {
        if self
            .inner
            .life
            .try_lock()
            .is_ok_and(|life| matches!(life.mode, Mode::Closed))
        {
            return;
        }
        let owner = self.inner.clone();
        self.inner.main.spawn(async move {
            if let Err(error) = owner.close().await {
                tracing::error!(%error,"embedded engine teardown failed");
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
                    tracing::error!(%error,"embedded runtime shutdown failed");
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
