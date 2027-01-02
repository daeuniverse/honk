//! Provider observations and supervisor-owned refresh admission.

use std::sync::atomic::{AtomicBool, Ordering};
use std::{collections::HashMap, mem::size_of, ops::Range, sync::Arc};

use axum::{
    Json,
    extract::Request,
    http::{StatusCode, Uri},
    response::{IntoResponse, Response},
};
use honk_config::subscription::Subscription;
use parking_lot::RwLock;
use serde::Serialize;
use serde_json::{Value, json};
use uuid::Uuid;

use super::{
    ApiError, ErrorCode, NativeState,
    catalog::snapshot_unavailable,
    invalid_query,
    operations::{OperationKind, OperationResult, OperationStore, Reservation},
    pages::{self, MAX_PAGE_SIZE, MAX_SNAPSHOT_BYTES, Pages},
    parse_query, timestamp,
    types::RequestId,
};
use crate::{
    control::ReloadOutcome,
    subscription::{
        SubscriptionMergeReply, SubscriptionSupervisorHandle,
        route::FetchFailure,
        supervisor::{ProviderLoad, RefreshRefusal, RefreshReport, RefreshState},
    },
};

#[derive(Clone, Serialize)]
pub(crate) struct Provider {
    id: String,
    name: String,
    kind: &'static str,
    url_redacted: Option<String>,
    format: Option<&'static str>,
    user_agent: Option<String>,
    update_interval: Option<u64>,
    refreshing: bool,
    refresh_operation_id: Option<String>,
    node_count: usize,
    updated_at: Option<String>,
    expires_at: Option<String>,
    traffic: Option<ProviderTraffic>,
    status: &'static str,
    last_error: Option<ProviderError>,
    download: Option<Value>,
    source: Option<ProviderSource>,
}

#[derive(Clone, serde::Serialize)]
struct ProviderSource {
    #[serde(flatten)]
    declaration: super::config::DeclarationSource,
    ua_span: Option<honk_config::parser::source_edit::SourceSpan>,
}

impl ProviderSource {
    fn from_ordinal(
        accepted: &crate::configuration::Accepted,
        ordinal: usize,
        row: &Subscription,
    ) -> Option<Self> {
        let loc = accepted.subscription_location(ordinal, row)?;
        Some(Self {
            declaration: accepted.declaration(loc.declaration),
            ua_span: loc.ua_span,
        })
    }
}

impl std::fmt::Debug for Provider {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Provider")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("node_count", &self.node_count)
            .field("status", &self.status)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Serialize)]
struct ProviderTraffic {
    upload_bytes: Option<String>,
    download_bytes: Option<String>,
    total_bytes: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
struct ProviderError {
    code: &'static str,
    message: &'static str,
    details: Option<Value>,
}

/// The message for a failure code that says more than the generic one.
fn error_message(code: &str) -> Option<&'static str> {
    match code {
        "route_unavailable" => Some(
            "The subscription's download route has no usable node yet, so it cannot carry the download. Set route to direct for this subscription.",
        ),
        _ => None,
    }
}

/// Refresh operations may expose failure facts, but not the selected route.
fn fetch_details(failure: &FetchFailure) -> Value {
    let mut details = json!({"stage": failure.stage});
    if let Some(status) = failure.http_status {
        details["http_status"] = json!(status);
    }
    if let Some(fact) = failure.socket_error {
        details["socket_error"] = json!(fact);
    }
    details
}

/// Names the configuration diagnostic that rejected a publication.
fn rejection_details(rejection: Option<&'static str>) -> Option<Value> {
    rejection.map(|code| json!({"diagnostic_code": code}))
}

impl Provider {
    fn inline(node_count: usize) -> Self {
        Self {
            id: "inline".into(),
            name: "inline".into(),
            kind: "inline",
            url_redacted: None,
            format: None,
            user_agent: None,
            update_interval: None,
            refreshing: false,
            refresh_operation_id: None,
            node_count,
            updated_at: None,
            expires_at: None,
            traffic: None,
            status: "ok",
            last_error: None,
            download: None,
            source: None,
        }
    }

    fn observed(
        subscription: &Subscription,
        load: ProviderLoad,
        node_count: usize,
        group_id: impl Fn(&str) -> Option<String>,
    ) -> Self {
        Self {
            source: None,
            id: subscription.id.to_string(),
            name: subscription.name.clone(),
            kind: "subscription",
            url_redacted: Some(subscription.url.clone()),
            format: load
                .format
                .map(crate::subscription::SubscriptionFormat::as_str),
            user_agent: Some(
                crate::subscription::effective_subscription_user_agent(subscription).to_owned(),
            ),
            update_interval: Some(subscription.update_interval),
            refreshing: load.refresh.is_some(),
            refresh_operation_id: match load.refresh {
                Some(RefreshState::Manual(id)) => Some(id.to_string()),
                _ => None,
            },
            node_count,
            updated_at: load.updated_at.map(timestamp),
            expires_at: load
                .userinfo
                .expire
                .and_then(|seconds| chrono::DateTime::from_timestamp(seconds.try_into().ok()?, 0))
                .map(|expires| timestamp(expires.into())),
            traffic: (load.userinfo.upload.is_some()
                || load.userinfo.download.is_some()
                || load.userinfo.total.is_some())
            .then(|| ProviderTraffic {
                upload_bytes: load.userinfo.upload.map(|bytes| bytes.to_string()),
                download_bytes: load.userinfo.download.map(|bytes| bytes.to_string()),
                total_bytes: load.userinfo.total.map(|bytes| bytes.to_string()),
            }),
            status: if load.error.is_some() && node_count == 0 {
                "error"
            } else if load.updated_at.is_none()
                || load.cached
                || load.error.is_some()
                || !subscription.enabled
                || node_count == 0
            {
                "stale"
            } else {
                "ok"
            },
            last_error: load.error.map(|code| ProviderError {
                code,
                message: error_message(code).unwrap_or(
                    "Provider loading or runtime publication did not complete successfully.",
                ),
                details: load
                    .fetch
                    .as_ref()
                    .map(|failure| {
                        let mut details = fetch_details(failure);
                        details["node"] = json!(failure.via.as_ref().map(|via| &via.node));
                        details["group_id"] = json!(
                            failure
                                .via
                                .as_ref()
                                .and_then(|via| via.group.as_deref())
                                .and_then(&group_id)
                        );
                        details
                    })
                    .or_else(|| rejection_details(load.rejection)),
            }),
            download: Some(
                super::geodata::Route::from_detour(&subscription.download_detour)
                    .unwrap_or_default()
                    .json(&group_id),
            ),
        }
    }

    fn mask_listener_secrets(mut self, secrets: &super::secrets::ListenerSecrets) -> Self {
        for value in std::iter::once(&mut self.name)
            .chain(self.url_redacted.iter_mut())
            .chain(self.user_agent.iter_mut())
        {
            if secrets.contains(value) {
                *value = secrets.mask(value).0;
            }
        }
        if let Some(Value::Object(details)) = self
            .last_error
            .as_mut()
            .and_then(|error| error.details.as_mut())
            && let Some(Value::String(node)) = details.get_mut("node")
        {
            *node = secrets.mask(node).0;
        }
        self
    }

    fn retained_bytes(&self) -> usize {
        size_of::<Self>()
            + self.id.capacity()
            + self.name.capacity()
            + self.source.as_ref().map_or(0, |s| {
                s.declaration.source_id.capacity() + s.declaration.content_sha256.capacity()
            })
            + self.url_redacted.as_ref().map_or(0, String::capacity)
            + self.user_agent.as_ref().map_or(0, String::capacity)
            + self
                .refresh_operation_id
                .as_ref()
                .map_or(0, String::capacity)
            + self.updated_at.as_ref().map_or(0, String::capacity)
            + self.expires_at.as_ref().map_or(0, String::capacity)
            + self.traffic.as_ref().map_or(0, |traffic| {
                traffic.upload_bytes.as_ref().map_or(0, String::capacity)
                    + traffic.download_bytes.as_ref().map_or(0, String::capacity)
                    + traffic.total_bytes.as_ref().map_or(0, String::capacity)
            })
            + self.download.as_ref().map_or(0, json_heap)
            + self
                .last_error
                .as_ref()
                .and_then(|error| error.details.as_ref())
                .map_or(0, json_heap)
    }
}

/// Heap `value` owns beyond its inline slot. A map is charged whole 11-entry nodes, the
/// `BTreeMap` layout; an ordered map would differ by a small constant.
fn json_heap(value: &Value) -> usize {
    match value {
        Value::String(text) => text.capacity(),
        Value::Array(items) => {
            items.capacity() * size_of::<Value>() + items.iter().map(json_heap).sum::<usize>()
        }
        Value::Object(map) => {
            map.len().div_ceil(11) * 11 * size_of::<(String, Value)>()
                + map
                    .iter()
                    .map(|(key, value)| key.capacity() + json_heap(value))
                    .sum::<usize>()
        }
        _ => 0,
    }
}

struct Snapshot {
    instance: String,
    rows: Vec<Provider>,
    bytes: usize,
}

impl pages::Snapshot for Snapshot {
    fn len(&self) -> usize {
        self.rows.len()
    }

    fn bytes(&self) -> usize {
        self.bytes
    }

    fn page(&self, rows: Range<usize>, next_cursor: Option<String>) -> Response {
        Json(json!({"providers": &self.rows[rows], "next_cursor": next_cursor})).into_response()
    }
}

#[derive(Clone)]
struct AttachedProvider {
    commands: SubscriptionSupervisorHandle,
    caches: bool,
}

pub(crate) struct ProviderApi {
    supervisor: RwLock<Option<AttachedProvider>>,
    /// Kept `pub(crate)` for `lib.rs` startup wiring; native API code uses the methods below.
    pub(crate) auto_update: RwLock<Option<Arc<AtomicBool>>>,
    snapshots: Pages<Snapshot>,
}

impl ProviderApi {
    pub(crate) fn new() -> Self {
        Self {
            supervisor: RwLock::new(None),
            auto_update: RwLock::new(None),
            snapshots: Pages::default(),
        }
    }

    pub(crate) fn has_auto_update(&self) -> bool {
        self.auto_update.read().is_some()
    }

    pub(crate) fn init_auto_update(&self, flag: Arc<AtomicBool>) {
        self.auto_update.write().get_or_insert(flag);
    }

    pub(crate) fn auto_update(&self) -> Option<bool> {
        self.auto_update
            .read()
            .as_ref()
            .map(|flag| flag.load(Ordering::Acquire))
    }

    pub(crate) fn set_auto_update(&self, enabled: bool) {
        let mut flag = self.auto_update.write();
        if let Some(current) = flag.as_ref() {
            current.store(enabled, Ordering::Release);
        } else {
            *flag = Some(Arc::new(AtomicBool::new(enabled)));
        }
        if let Some(supervisor) = self.supervisor.read().as_ref() {
            supervisor.commands.as_ref().schedule_changed.notify_one();
        }
    }

    pub(crate) fn attach(&self, supervisor: SubscriptionSupervisorHandle, caches: bool) {
        let mut flag = self.auto_update.write();
        if let Some(previous) = flag.replace(Arc::clone(&supervisor.as_ref().auto_update)) {
            supervisor
                .as_ref()
                .auto_update
                .store(previous.load(Ordering::Acquire), Ordering::Release);
        }
        supervisor.as_ref().schedule_changed.notify_one();
        *self.supervisor.write() = Some(AttachedProvider {
            commands: supervisor,
            caches,
        });
    }

    /// `create_options` gives the value an omitted field takes, so it reports
    /// the asset defaults over the built-in ones.
    pub(crate) fn capability(
        &self,
        assets: &honk_config::assets::AssetsConfig,
        secrets: &super::secrets::ListenerSecrets,
    ) -> Value {
        let base = assets.subscription_base();
        let mut create_options = json!({
            "update_interval": base.update_interval,
            "user_agent": secrets.mask_borrowed(crate::subscription::effective_subscription_user_agent(&base)),
            "route": if assets.route.is_empty() { "routing".into() } else { secrets.mask_borrowed(&assets.route) },
        });
        if self.caches() {
            create_options["cache"] = json!(base.cache);
        }
        json!({"available": true, "can_refresh": self.supervisor.read().as_ref().is_some_and(|attached| !attached.commands.command_tx.is_closed()), "create_options": create_options, "max_page_size": MAX_PAGE_SIZE})
    }

    /// Whether a subscription's `cache` setting has any effect in this run.
    pub(crate) fn caches(&self) -> bool {
        self.supervisor
            .read()
            .as_ref()
            .is_some_and(|attached| attached.caches)
    }
}

pub(super) async fn list(
    state: &NativeState,
    uri: &Uri,
    id: &RequestId,
) -> Result<Response, ApiError> {
    let query = parse_query(uri, &["limit", "cursor"], id)?;
    let limit = pages::limit(&query, id)?;
    let service = &state.observation.providers;
    if let Some(cursor) = query.get("cursor") {
        let instance = state.observation.core.instance_id();
        return service.snapshots.resume(
            cursor,
            limit,
            |snapshot| snapshot.instance == instance,
            id,
        );
    }
    let (config, identity, supervisor) = {
        let current = state.published.load();
        (
            Arc::clone(&current.config),
            current.catalog.clone().expect("attached observation"),
            service
                .supervisor
                .read()
                .as_ref()
                .map(|attached| attached.commands.clone()),
        )
    };
    let sources = &state.observation.configuration;
    let secrets = sources.secrets_with(&config);
    let authority = sources.sources.accepted.read();
    let accepted = authority.as_ref();
    let mut estimate =
        config
            .subscriptions
            .iter()
            .enumerate()
            .fold(0usize, |bytes, (ordinal, subscription)| {
                let extra = accepted
                    .and_then(|a| {
                        a.subscription_location(ordinal, subscription).map(|s| {
                            let i = s.declaration.source_index;
                            a.ids[&a.update.sources[i].path].len() + a.hashes[i].len()
                        })
                    })
                    .unwrap_or(0);
                bytes
                    .saturating_add(extra)
                    .saturating_add(size_of::<Provider>() + 256)
                    .saturating_add(subscription.name.len())
                    .saturating_add(subscription.url.len())
                    .saturating_add(
                        crate::subscription::effective_subscription_user_agent(subscription).len(),
                    )
            });
    if estimate >= MAX_SNAPSHOT_BYTES {
        return Err(snapshot_unavailable(id));
    }
    let mut counts: HashMap<_, usize> = config.subscriptions.iter().map(|s| (s.id, 0)).collect();
    let mut inline_count = 0;
    for node in &config.nodes {
        if let Some(count) = node.subscription_id.and_then(|id| counts.get_mut(&id)) {
            *count += 1;
        } else if super::catalog::is_inline_node(node) {
            inline_count += 1;
        }
    }
    let inline = Provider::inline(inline_count);
    let mut bytes = size_of::<Snapshot>()
        + state.observation.core.instance_id().len()
        + inline.retained_bytes();
    let mut rows = Vec::with_capacity(config.subscriptions.len() + 1);
    rows.push(inline);
    for (ordinal, subscription) in config.subscriptions.iter().enumerate() {
        let load = supervisor
            .as_ref()
            .map(|owner| {
                crate::subscription::supervisor::ProviderLoad::from((owner.as_ref(), subscription))
            })
            .unwrap_or_default();
        if matches!(load.refresh, Some(RefreshState::Manual(_))) {
            estimate = estimate.saturating_add(uuid::fmt::Hyphenated::LENGTH);
            if estimate >= MAX_SNAPSHOT_BYTES {
                return Err(snapshot_unavailable(id));
            }
        }
        let group_id = |name: &str| identity.groups.get(name).cloned();
        let mut row = Provider::observed(subscription, load, counts[&subscription.id], group_id)
            .mask_listener_secrets(&secrets);
        row.source = accepted.and_then(|a| ProviderSource::from_ordinal(a, ordinal, subscription));
        bytes += row.retained_bytes();
        if bytes > MAX_SNAPSHOT_BYTES {
            return Err(snapshot_unavailable(id));
        }
        rows.push(row);
    }
    rows[1..].sort_unstable_by(|a, b| a.id.cmp(&b.id));
    service.snapshots.first(
        Snapshot {
            instance: state.observation.core.instance_id().to_owned(),
            rows,
            bytes,
        },
        limit,
        id,
    )
}

pub(super) async fn detail(
    state: &NativeState,
    provider_id: &str,
    uri: &Uri,
    id: &RequestId,
) -> Result<Response, ApiError> {
    parse_query(uri, &[], id)?;
    if provider_id == "inline" {
        let config = state.published.load().config.clone();
        let count = config
            .nodes
            .iter()
            .filter(|node| super::catalog::is_inline_node(node))
            .count();
        return Ok(Json(Provider::inline(count)).into_response());
    }
    let provider_id = Uuid::parse_str(provider_id).map_err(|_| not_found())?;
    let current = state.published.load();
    provider_value(
        &current.config,
        state
            .observation
            .providers
            .supervisor
            .read()
            .as_ref()
            .map(|attached| &attached.commands),
        provider_id,
        Some(&state.observation.configuration),
        |name| current.catalog.as_ref()?.groups.get(name).cloned(),
    )
    .map(|value| Json(value).into_response())
    .ok_or_else(not_found)
}

pub(super) fn provider_value(
    config: &honk_config::Config,
    supervisor: Option<&SubscriptionSupervisorHandle>,
    provider_id: Uuid,
    sources: Option<&super::config::ConfigService>,
    group_id: impl Fn(&str) -> Option<String>,
) -> Option<Value> {
    let (ordinal, subscription) = config
        .subscriptions
        .iter()
        .enumerate()
        .find(|(_, s)| s.id == provider_id)?;
    let load = supervisor
        .map(|s| crate::subscription::supervisor::ProviderLoad::from((s.as_ref(), subscription)))
        .unwrap_or_default();
    let count = config
        .nodes
        .iter()
        .filter(|node| node.subscription_id == Some(provider_id))
        .count();
    let secrets = sources.map_or_else(
        || super::secrets::ListenerSecrets::from_config(config),
        |s| s.secrets_with(config),
    );
    let mut row =
        Provider::observed(subscription, load, count, group_id).mask_listener_secrets(&secrets);
    row.source = sources.and_then(|s| {
        ProviderSource::from_ordinal(s.sources.accepted.read().as_ref()?, ordinal, subscription)
    });
    serde_json::to_value(row).ok()
}

pub(super) async fn refresh(
    state: &NativeState,
    provider_id: &str,
    request: Request,
    id: &RequestId,
) -> Result<Response, ApiError> {
    parse_query(request.uri(), &[], id)?;
    if provider_id == "inline" {
        return Err(not_refreshable());
    }
    let key = super::config::request_header(&request, "idempotency-key")
        .map_err(|_| invalid_query(id))?
        .map(str::to_owned);
    let body = super::body::buffered(request.into_body()).await;
    if !body.is_empty() || key.as_deref() == Some("") {
        return Err(invalid_query(id));
    }
    let uuid = Uuid::parse_str(provider_id).map_err(|_| not_found())?;
    let subscription = state
        .published
        .load()
        .config
        .subscriptions
        .iter()
        .find(|subscription| subscription.id == uuid)
        .cloned();
    let operations = &state.observation.operations;
    let path = format!("/api/v1/providers/{provider_id}/refresh");
    let Some(subscription) = subscription else {
        if let Some(replay) =
            operations.replay(state.principal(), "POST", &path, key.as_deref(), &body)?
        {
            return Ok(replay.admission().await?.into_response());
        }
        return Err(not_found());
    };
    let reservation = operations.reserve(
        state.principal(),
        "POST",
        &path,
        key.as_deref(),
        &body,
        OperationKind::ProviderRefresh,
    )?;
    let admission = reservation.admission();
    if reservation.fresh {
        let prepared = async {
            state.require_running()?;
            let config = state.published.load().config.clone();
            state.require_running()?;
            if !subscription.enabled {
                return Err(not_refreshable());
            }
            let supervisor = state
                .observation
                .providers
                .supervisor
                .read()
                .as_ref()
                .map(|attached| attached.commands.clone())
                .ok_or_else(not_refreshable)?;
            let group_id =
                |name: &str| super::geodata::group_id(&state.observation.core.catalog, name);
            let display = Provider::observed(&subscription, ProviderLoad::default(), 0, group_id)
                .mask_listener_secrets(&state.observation.configuration.secrets_with(&config));
            Ok((subscription, supervisor, display))
        }
        .await;
        match prepared {
            Ok((subscription, supervisor, display)) => supervisor.refresh(
                subscription,
                Box::new(RefreshOperation {
                    reservation,
                    operations: Arc::clone(operations),
                    instance: state.observation.core.instance_id().to_owned(),
                    display_name: display.name,
                    display_url: display.url_redacted.expect("subscription URL is present"),
                    display_user_agent: display.user_agent,
                    display_download: display.download,
                }),
            )?,
            Err(error) => {
                operations.reject(&reservation.id, error.clone());
                return Err(error);
            }
        }
    }
    Ok(admission.await?.into_response())
}

pub(crate) struct RefreshOperation {
    pub(crate) reservation: Reservation,
    pub(crate) operations: Arc<OperationStore>,
    pub(crate) instance: String,
    pub(crate) display_name: String,
    pub(crate) display_url: String,
    pub(crate) display_user_agent: Option<String>,
    pub(crate) display_download: Option<Value>,
}

impl RefreshReport for RefreshOperation {
    fn operation_id(&self) -> Uuid {
        Uuid::parse_str(&self.reservation.id).expect("generated operation UUID")
    }
    fn accept(&self, provider: Uuid) {
        self.operations
            .accept_with_target(&self.reservation.id, Some(provider));
    }
    fn running(&self) {
        self.operations.running(&self.reservation.id);
    }
    fn reject(self: Box<Self>, refusal: RefreshRefusal) {
        self.operations.reject(&self.reservation.id, refusal.into());
    }

    fn finish(
        self: Box<Self>,
        subscription: &Subscription,
        load: ProviderLoad,
        result: Result<SubscriptionMergeReply, &'static str>,
    ) {
        let id = &self.reservation.id;
        match result {
            Ok(reply) => {
                match reply.outcome {
                    ReloadOutcome::Noop { .. } | ReloadOutcome::Committed { .. } => {
                        let mut provider =
                            Provider::observed(subscription, load, reply.node_count, |_| None);
                        provider.name = self.display_name;
                        provider.url_redacted = Some(self.display_url);
                        provider.user_agent = self.display_user_agent;
                        provider.download = self.display_download;
                        self.operations
                            .succeed(id, OperationResult::ProviderRefresh(provider.into()));
                    }
                    ReloadOutcome::CommittedDegraded { generation } => {
                        self.operations.fail(id, "publication_degraded", "Provider nodes were committed but the runtime is degraded.", Some(json!({"committed": true, "active_generation_id": format!("{}:{generation}", self.instance), "datapath_generation_id": null})));
                    }
                    ReloadOutcome::Rejected => {
                        self.operations.fail(id, "publication_rejected", "Provider runtime publication was rejected; active nodes were retained.", rejection_details(reply.rejection));
                    }
                }
            }
            Err(code) => {
                // A stopped supervisor can return the previous fetch's failure in `load`.
                let fetch = load.fetch.as_ref().filter(|_| code == "fetch_failed");
                let parse_failed = fetch.is_some_and(|f| f.stage == "parse_failed");
                let message = if parse_failed {
                    "The subscription was downloaded, but no usable nodes could be parsed from the response body."
                } else {
                    error_message(code).unwrap_or("Provider refresh did not complete successfully.")
                };
                let details = fetch
                    .filter(|f| {
                        parse_failed
                            || f.http_status.is_some()
                            || f.socket_error.is_some()
                            || f.stage == crate::subscription::REDIRECT_DOWNGRADE
                    })
                    .map(fetch_details);
                self.operations.fail(id, code, message, details);
            }
        }
    }
}

impl From<RefreshRefusal> for ApiError {
    fn from(refusal: RefreshRefusal) -> Self {
        match refusal {
            RefreshRefusal::NotRefreshable => not_refreshable(),
            RefreshRefusal::Busy(operation_id) => busy(operation_id),
            RefreshRefusal::Unavailable => unavailable(),
        }
    }
}

fn unavailable() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        ErrorCode::TemporarilyUnavailable,
        "Provider refresh admission is temporarily unavailable.",
        None,
    )
    .with_retry_after(1)
}
fn busy(operation_id: Option<Uuid>) -> ApiError {
    let error = ApiError::new(
        StatusCode::CONFLICT,
        ErrorCode::StateConflict,
        "A refresh for this provider is already in flight.",
        None,
    );
    match operation_id {
        Some(id) => error.with_details(json!({"operation_id": id})),
        None => error,
    }
}
fn not_refreshable() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        ErrorCode::CapabilityNotSupported,
        "This provider cannot be refreshed.",
        None,
    )
}
pub(super) fn not_found() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        ErrorCode::ResourceNotFound,
        "Provider was not found.",
        None,
    )
}

#[cfg(test)]
mod tests;

impl crate::subscription::SubscriptionFormat {
    fn as_str(self) -> &'static str {
        match self {
            Self::Clash => "clash",
            Self::SingBox => "sing_box",
            Self::Sip008 => "sip008",
            Self::Uri => "uri",
            Self::Records => "records",
        }
    }
}

impl SubscriptionSupervisorHandle {
    pub(crate) fn refresh(
        &self,
        subscription: Subscription,
        operation: Box<dyn crate::subscription::supervisor::RefreshReport>,
    ) -> Result<(), RefreshRefusal> {
        if let Err(error) = self.command_tx.try_send((subscription, operation).into()) {
            if let crate::subscription::supervisor::SupervisorCommand::Refresh {
                operation, ..
            } = error.into_inner()
            {
                operation.reject(RefreshRefusal::Unavailable);
            }
            return Err(RefreshRefusal::Unavailable);
        }
        Ok(())
    }
}
