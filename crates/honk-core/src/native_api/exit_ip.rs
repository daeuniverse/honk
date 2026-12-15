//! Explicit egress diagnostics. Only the I/O is cancellable; the worker owns cleanup and capacity.
use super::{
    ApiError, ErrorCode, NativeState, body, config, probes, security::RequestRate, types::RequestId,
};
use crate::marked_http;
use axum::{
    Json,
    extract::Request,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use honk_config::types::NodeProtocol;
use honk_outbound::{
    alive::IpVersion,
    group::OwnedTarget,
    runtime::{EphemeralRouteGuard, EphemeralRuntimeGuard, OutboundRuntimeRegistry},
    socket_error::PhysicalSocketError,
};
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, LazyLock},
    time::{Duration, SystemTime},
};
use tokio::{
    sync::{Semaphore, oneshot, watch},
    task::JoinSet,
    time::Instant,
};
use uuid::Uuid;

pub(crate) const PATH: &str = "/api/v1/x-honk/exit-ip";
const MAX_ACTIVE: usize = 4;
const LIMIT: usize = 4096;
const TIMEOUT: Duration = Duration::from_secs(8);
static ENDPOINTS: LazyLock<[url::Url; 2]> = LazyLock::new(|| {
    [
        "https://1.1.1.1/cdn-cgi/trace",
        "https://[2606:4700:4700::1111]/cdn-cgi/trace",
    ]
    .map(|s| url::Url::parse(s).expect("fixed HTTPS endpoint"))
});

#[derive(Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum IpMode {
    #[default]
    Auto,
    Ipv4,
    Ipv6,
    Both,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Query {
    target: probes::Target,
    #[serde(default)]
    ip_version: IpMode,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Failure {
    TargetAmbiguous,
    TargetBlocked,
    ProtocolUnsupported,
    Timeout,
    Cancelled,
    LocalRefusal,
    DialFailed,
    TlsFailed,
    HttpFailed,
    HttpStatusRejected,
    RedirectRejected,
    ResponseTooLarge,
    InvalidTrace,
}

#[derive(Serialize)]
struct Row {
    ip: Option<IpAddr>,
    resolved_node_id: Option<Uuid>,
    target: &'static str,
    error: Option<Failure>,
    socket_error: Option<PhysicalSocketError>,
}
#[derive(Serialize)]
struct Answer {
    observed_at: String,
    #[serde(flatten)]
    query: Query,
    ipv4: Option<Row>,
    ipv6: Option<Row>,
}

struct Gate {
    epoch: Option<watch::Sender<bool>>,
    closed: bool,
    jobs: JoinSet<()>,
}
pub(crate) struct ExitIpService {
    rate: RequestRate,
    capacity: Arc<Semaphore>,
    gate: parking_lot::Mutex<Gate>,
    drain: tokio::sync::Mutex<()>,
    client: tokio::sync::OnceCell<marked_http::Client>,
    #[cfg(test)]
    fixture: std::sync::OnceLock<([SocketAddr; 2], Duration)>,
}
impl ExitIpService {
    pub(super) fn new() -> Self {
        Self {
            rate: RequestRate::new(),
            capacity: Arc::new(Semaphore::new(MAX_ACTIVE)),
            gate: parking_lot::Mutex::new(Gate {
                epoch: Some(watch::channel(false).0),
                closed: false,
                jobs: JoinSet::new(),
            }),
            drain: Default::default(),
            client: Default::default(),
            #[cfg(test)]
            fixture: Default::default(),
        }
    }
    pub(super) fn capability(&self, state: &NativeState) -> serde_json::Value {
        serde_json::json!({"available":state.require_running().is_ok() && self.gate.lock().epoch.is_some(),"targets":["node","group"],"ip_versions":["auto","ipv4","ipv6","both"],"limits":{"max_active":MAX_ACTIVE,"timeout_ms":TIMEOUT.as_millis(),"max_response_bytes":LIMIT,"per_principal_requests_per_minute":super::security::REQUESTS_PER_MINUTE,"global_requests_per_minute":super::security::REQUESTS_PER_MINUTE}})
    }
    fn timeout(&self) -> Duration {
        #[cfg(test)]
        if let Some((_, by)) = self.fixture.get() {
            return *by;
        }
        TIMEOUT
    }
    fn address(&self, index: usize) -> SocketAddr {
        #[cfg(test)]
        if let Some((peers, _)) = self.fixture.get() {
            return peers[index];
        }
        let host = ENDPOINTS[index]
            .host_str()
            .unwrap()
            .trim_matches(['[', ']']);
        SocketAddr::new(host.parse().expect("fixed IP"), 443)
    }
    fn submit(
        &self,
        state: Arc<NativeState>,
        query: Query,
    ) -> Result<oneshot::Receiver<Result<Answer, ApiError>>, ApiError> {
        let mut gate = self.gate.lock();
        let mut epoch = gate.epoch.as_ref().ok_or_else(unavailable)?.subscribe();
        let permit = Arc::clone(&self.capacity)
            .try_acquire_owned()
            .map_err(|_| unavailable())?;
        while let Some(result) = gate.jobs.try_join_next() {
            report_join(result);
        }
        let deadline = Instant::now() + self.timeout();
        let (mut reply, receive) = oneshot::channel();
        gate.jobs.spawn(async move {
            let (cancel, io) = watch::channel(false);
            let mut work = std::pin::pin!(run(&state, query, deadline, io));
            let result = tokio::select! { biased;
                _ = reply.closed() => None,
                _ = epoch.wait_for(|v| *v) => None,
                done = &mut work => Some(done),
            };
            let result = match result {
                Some(done) => done,
                None => {
                    cancel.send_replace(true);
                    work.await
                }
            };
            drop(permit);
            let _ = reply.send(result);
        });
        Ok(receive)
    }
    async fn drain(&self, terminal: bool) {
        let _drain = self.drain.lock().await;
        {
            let mut gate = self.gate.lock();
            gate.closed |= terminal;
            if let Some(epoch) = gate.epoch.take() {
                epoch.send_replace(true);
            }
        }
        // The set stays owned across cancellation of a shutdown waiter.
        while let Some(result) =
            std::future::poll_fn(|cx| self.gate.lock().jobs.poll_join_next(cx)).await
        {
            report_join(result);
        }
    }
    pub(crate) async fn shutdown(&self) {
        self.drain(true).await;
    }
    #[cfg(all(feature = "embedded", packet_datapath))]
    pub(crate) async fn cancel_and_drain(&self) {
        self.drain(false).await;
    }
    #[cfg(all(feature = "embedded", packet_datapath))]
    pub(crate) fn resume(&self) {
        let mut gate = self.gate.lock();
        if !gate.closed {
            gate.epoch = Some(watch::channel(false).0);
        }
    }
}
fn report_join(result: Result<(), tokio::task::JoinError>) {
    if result.is_err() {
        tracing::error!("exit IP diagnostic worker failed");
    }
}
fn unavailable() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        ErrorCode::ServiceUnavailable,
        "Exit IP query unavailable",
        None,
    )
}
fn not_found() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        ErrorCode::ResourceNotFound,
        "Exit IP target not found",
        None,
    )
}
pub(super) async fn serve(
    state: Arc<NativeState>,
    request: Request,
    id: &RequestId,
) -> Result<Response, ApiError> {
    if request.uri().query().is_some() {
        return Err(super::invalid_query(id));
    }
    config::json_type(&request)?;
    let query = body::decode(&body::buffered(request.into_body()).await, || {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorCode::InvalidRequest,
            "Invalid exit IP query",
            None,
        )
    })?;
    if state.shutdown.requested() {
        return Err(unavailable());
    }
    state.require_running().map_err(|_| unavailable())?;
    let service = &state.observation.exit_ip;
    service.rate.admit(id)?;
    let answer = service
        .submit(Arc::clone(&state), query)?
        .await
        .map_err(|_| unavailable())??;
    Ok(Json(answer).into_response())
}
struct Plan {
    targets: [Option<OwnedTarget>; 2],
    registry: Arc<OutboundRuntimeRegistry>,
    dns: crate::dns::service::name_resolution::diagnostic::PinnedNameResolver,
    connect_timeout: Duration,
}
async fn capture(state: &NativeState, query: &Query) -> Result<Plan, ApiError> {
    let _backend = state.backend.read().await;
    let current = state.published.load();
    let config = &current.config;
    let manager = Arc::clone(&current.group_manager);
    let registry = Arc::clone(&current.runtime_registry);
    let identity = current.catalog.clone().expect("attached observation");
    let dns = state
        .dns
        .pin_name_resolution(honk_outbound::bootstrap::BootstrapResolver::parse(
            &config.global.bootstrap_resolver,
        ))
        .map_err(|_| unavailable())?;
    let mut targets = [None, None];
    let (node, group) = match &query.target {
        probes::Target::Node { node_id } => {
            let id = Uuid::parse_str(node_id).map_err(|_| not_found())?;
            (
                Some(
                    config
                        .nodes
                        .iter()
                        .find(|n| n.id == id)
                        .ok_or_else(not_found)?,
                ),
                None,
            )
        }
        probes::Target::Group { group_id } => (
            None,
            Some(identity.group_name(group_id).ok_or_else(not_found)?),
        ),
    };
    for (i, family) in [IpVersion::V4, IpVersion::V6].into_iter().enumerate() {
        if (i == 0 && query.ip_version == IpMode::Ipv6)
            || (i == 1 && query.ip_version == IpMode::Ipv4)
        {
            continue;
        }
        targets[i] = match node {
            Some(node) => Some(OwnedTarget::node(node.clone())),
            None => manager.peek_tcp_target(group.unwrap(), family),
        };
    }
    Ok(Plan {
        targets,
        registry,
        dns,
        connect_timeout: Duration::from_millis(config.global.connect_timeout_ms),
    })
}
async fn interrupt<T>(
    deadline: Instant,
    mut cancel: watch::Receiver<bool>,
    future: impl Future<Output = T>,
) -> Result<T, Failure> {
    tokio::select! { biased; _ = cancel.wait_for(|v| *v) => Err(Failure::Cancelled), _ = tokio::time::sleep_until(deadline) => Err(Failure::Timeout), out = future => Ok(out) }
}
async fn run(
    state: &NativeState,
    query: Query,
    deadline: Instant,
    cancel: watch::Receiver<bool>,
) -> Result<Answer, ApiError> {
    let plan = interrupt(deadline, cancel.clone(), capture(state, &query))
        .await
        .map_err(|_| unavailable())??;
    // A dual-family query must not inline two complete TLS/dial futures on the worker stack.
    let one = |i| Box::pin(family(state, &plan, i, deadline, cancel.clone()));
    let (ipv4, ipv6) = match query.ip_version {
        IpMode::Ipv4 => (Some(one(0).await?), None),
        IpMode::Ipv6 => (None, Some(one(1).await?)),
        IpMode::Both => {
            let (a, b) = tokio::join!(one(0), one(1));
            (Some(a?), Some(b?))
        }
        IpMode::Auto => {
            let first = one(0).await?;
            let retry = first
                .error
                .is_some_and(|e| !matches!(e, Failure::Timeout | Failure::Cancelled))
                && !*cancel.borrow()
                && Instant::now() < deadline;
            (Some(first), if retry { Some(one(1).await?) } else { None })
        }
    };
    Ok(Answer {
        query,
        ipv4,
        ipv6,
        observed_at: super::timestamp(SystemTime::now()),
    })
}
enum Private {
    Node(EphemeralRuntimeGuard),
    Route(EphemeralRouteGuard),
}
impl Private {
    async fn close(&mut self) -> Result<(), ApiError> {
        match self {
            Self::Node(g) => g.close().await,
            Self::Route(g) => g.close().await,
        }
        .map_err(|_| unavailable())
    }
}
async fn family(
    state: &NativeState,
    plan: &Plan,
    index: usize,
    by: Instant,
    cancel: watch::Receiver<bool>,
) -> Result<Row, ApiError> {
    let mut row = Row {
        ip: None,
        resolved_node_id: None,
        target: ENDPOINTS[index].as_str(),
        error: None,
        socket_error: None,
    };
    let Some(target) = &plan.targets[index] else {
        row.error = Some(Failure::TargetAmbiguous);
        return Ok(row);
    };
    if target.node.protocol() == NodeProtocol::Block {
        row.error = Some(Failure::TargetBlocked);
        return Ok(row);
    }
    row.resolved_node_id = target
        .route()
        .map(|r| r.exit())
        .or_else(|| {
            target
                .node
                .resolved_chain_hops()
                .and_then(|h| h.last().copied())
        })
        .or(Some(target.node.id));
    let result = exchange(
        state,
        plan,
        target,
        index,
        by,
        cancel,
        &mut row.socket_error,
    )
    .await?;
    match result {
        Ok(ip) => row.ip = Some(ip),
        Err(reason) => row.error = Some(reason),
    }
    Ok(row)
}
async fn exchange(
    state: &NativeState,
    plan: &Plan,
    target: &OwnedTarget,
    index: usize,
    by: Instant,
    cancel: watch::Receiver<bool>,
    fact: &mut Option<PhysicalSocketError>,
) -> Result<Result<IpAddr, Failure>, ApiError> {
    let generation = &plan.registry;
    if generation.is_shutdown() {
        return Ok(Err(Failure::Cancelled));
    }
    let direct = target.node.protocol() == NodeProtocol::Direct && target.route().is_none();
    let guard = match target.route() {
        Some(route) => generation
            .try_ephemeral_route_guarded(route)
            .map(Private::Route),
        None => generation
            .try_ephemeral_guarded(&target.node)
            .map(Private::Node),
    };
    let Ok(mut guard) = guard else {
        return Ok(Err(Failure::LocalRefusal));
    };
    let service = &state.observation.exit_ip;
    let addr = service.address(index);
    let dial = async {
        let timeout = plan
            .connect_timeout
            .min(by.saturating_duration_since(Instant::now()));
        if direct {
            let _permit = generation.acquire_dial_permit().await;
            return honk_outbound::util::connect_marked_addr(
                addr,
                Some(honk_outbound::util::bypass_mark()),
                timeout,
            )
            .await
            .map(|s| Box::new(s) as Box<dyn crate::proxy::AsyncReadWrite>)
            .map_err(anyhow::Error::from);
        }
        let rt;
        let (scope, entry) = match &guard {
            Private::Node(g) => {
                rt = g.runtime();
                (&*rt, rt.chain_entry_node().unwrap_or(&rt.node))
            }
            Private::Route(g) => {
                let first = &g.runtime().hops()[0];
                (first.as_ref(), first.node.as_ref())
            }
        };
        let handler = state.proxy_registry.find(target.node.protocol()).ok_or(
            honk_outbound::proxy::MissingProtocolHandler(target.node.protocol()),
        )?;
        let pins = probes::physical_server_pins(&plan.dns, entry)
            .await
            .map_err(|_| honk_outbound::proxy::PacketRejection::Policy)?
            .ok_or_else(|| anyhow::anyhow!("physical entry unavailable"))?;
        let stream = probes::pinned_operation(scope, generation, pins, async {
            match &guard {
                Private::Node(g) => {
                    honk_outbound::proxy::TcpOutbound::dial_runtime(
                        handler,
                        g.runtime(),
                        addr,
                        None,
                        timeout,
                    )
                    .await
                }
                Private::Route(g) => {
                    state
                        .proxy_registry
                        .dial_ephemeral_route_tcp(g, addr, timeout)
                        .await
                }
            }
        })
        .await?;
        Ok(stream.into_boxed_io())
    };
    let result = match interrupt(by, cancel.clone(), dial).await {
        Err(reason) => Err(reason),
        Ok(Err(error)) => {
            *fact = PhysicalSocketError::extract(error.as_ref());
            Err(dial_error(&error))
        }
        Ok(Ok(stream)) => {
            let client = service
                .client
                .get_or_try_init(|| async { marked_http::Client::new() })
                .await;
            match client {
                Err(_) => Err(Failure::TlsFailed),
                Ok(client) => match client
                    .get_over_joined(stream, &ENDPOINTS[index], by, cancel, LIMIT)
                    .await
                {
                    Ok(reply) => trace(reply, index),
                    Err(e) => Err(match e.stage {
                        "cancelled" => Failure::Cancelled,
                        "download_timeout" => Failure::Timeout,
                        "tls_failed" => Failure::TlsFailed,
                        "asset_too_large" => Failure::ResponseTooLarge,
                        _ => Failure::HttpFailed,
                    }),
                },
            }
        }
    };
    guard.close().await?;
    Ok(result)
}
fn dial_error(e: &anyhow::Error) -> Failure {
    use honk_outbound::proxy::{
        DialFailureScope, MissingProtocolHandler, TunnelUnsupported, dial_failure_scope,
    };
    if e.chain()
        .any(|e| e.is::<MissingProtocolHandler>() || e.is::<TunnelUnsupported>())
    {
        Failure::ProtocolUnsupported
    } else if dial_failure_scope(e.as_ref()) == DialFailureScope::LocalRejection
        || e.chain().any(|cause| {
            cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(honk_outbound::util::socket_protection_refused)
        })
    {
        Failure::LocalRefusal
    } else if e.chain().any(|e| {
        e.downcast_ref::<std::io::Error>()
            .is_some_and(|e| e.kind() == std::io::ErrorKind::TimedOut)
    }) {
        Failure::Timeout
    } else {
        Failure::DialFailed
    }
}
fn trace(reply: marked_http::Reply, index: usize) -> Result<IpAddr, Failure> {
    if marked_http::followed_redirect(reply.status) {
        return Err(Failure::RedirectRejected);
    }
    if !reply.status.is_success() {
        return Err(Failure::HttpStatusRejected);
    }
    let text = std::str::from_utf8(&reply.body).map_err(|_| Failure::InvalidTrace)?;
    let mut values = text.lines().filter_map(|s| s.strip_prefix("ip="));
    let ip = values
        .next()
        .and_then(|s| s.parse::<IpAddr>().ok())
        .ok_or(Failure::InvalidTrace)?;
    if values.next().is_some() || ip.is_ipv4() != (index == 0) {
        return Err(Failure::InvalidTrace);
    }
    Ok(ip)
}
#[cfg(test)]
pub(crate) mod tests;
