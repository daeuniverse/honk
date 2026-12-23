//! Synchronous managed-entry actions use the daemon-owned source coordinator.

use std::sync::Arc;

use axum::{
    Json,
    extract::Request,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use super::{
    ApiError, ErrorCode, NativeState, config, parse_query,
    types::{RequestId, WriteRefusal},
};

/// One year, the contract's ceiling for `update_interval`.
const MAX_UPDATE_INTERVAL: u64 = 365 * 24 * 60 * 60;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NodeCreate {
    name: String,
    #[serde(default, deserialize_with = "super::body::present")]
    link: Option<String>,
    #[serde(default, deserialize_with = "super::body::present")]
    hops: Option<Vec<String>>,
}

pub(super) enum NodeSource {
    Link(String),
    Hops(Vec<String>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProviderCreate {
    pub(super) name: String,
    pub(super) kind: String,
    pub(super) url: String,
    pub(super) update_interval: Option<u64>,
    pub(super) user_agent: Option<String>,
    pub(super) cache: Option<bool>,
    #[serde(default, deserialize_with = "super::body::present")]
    pub(super) route: Option<String>,
}

impl ProviderCreate {
    pub(super) fn options(&self) -> honk_config::parser::source_edit::SubscriptionOptions<'_> {
        honk_config::parser::source_edit::SubscriptionOptions {
            update_interval: self.update_interval,
            user_agent: self.user_agent.as_deref(),
            cache: self.cache,
            route: self.route.as_deref(),
        }
    }
}

#[derive(Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct ProviderPatch {
    #[serde(default, deserialize_with = "super::body::present")]
    pub(super) name: Option<String>,
    #[serde(default, deserialize_with = "super::body::present")]
    pub(super) user_agent: Option<Option<String>>,
    #[serde(default, deserialize_with = "super::body::present")]
    pub(super) update_interval: Option<u64>,
    #[serde(default, deserialize_with = "super::body::present")]
    pub(super) cache: Option<bool>,
    #[serde(default, deserialize_with = "super::body::present")]
    pub(super) route: Option<Option<String>>,
}

fn provider_field_error(message: &'static str, field: &str) -> ApiError {
    invalid_value(message, json!({"resource":"/providers", "field":field}))
}

pub(super) fn validate_provider_route(
    route: Option<&str>,
    config: &honk_config::Config,
) -> Result<(), ApiError> {
    if route.is_some_and(|route| {
        route.trim().is_empty()
            || route.chars().count() > 64
            || route.chars().any(char::is_control)
            || !config.valid_download_detour(route)
    }) {
        return Err(provider_field_error(
            "Route must be direct, routing or a configured group of at most 64 characters without control characters",
            "route",
        ));
    }
    Ok(())
}

fn validate_provider_options(
    name: Option<&str>,
    user_agent: Option<&str>,
    interval: Option<u64>,
    url: Option<&str>,
    cache: Option<bool>,
    caches: bool,
) -> Result<(), ApiError> {
    if name.is_some_and(|name| {
        name.trim().is_empty()
            || !(1..=64).contains(&name.chars().count())
            || name.chars().any(char::is_control)
    }) {
        return Err(provider_field_error(
            "Provider name must be 1 to 64 characters without control characters",
            "name",
        ));
    }
    if interval.is_some_and(|seconds| seconds > MAX_UPDATE_INTERVAL) {
        return Err(provider_field_error(
            "Provider update interval must be at most one year in seconds",
            "update_interval",
        ));
    }
    if user_agent.is_some_and(|agent| {
        !(1..=256).contains(&agent.len())
            || !agent.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
    }) {
        return Err(provider_field_error(
            "Provider user agent must be 1 to 256 printable ASCII characters",
            "user_agent",
        ));
    }
    if let Some(url) = url {
        if !(1..=4096).contains(&url.chars().count()) {
            return Err(provider_field_error(
                "Provider URL must be 1 to 4096 characters",
                "url",
            ));
        }
        if !(url.starts_with("http://") || url.starts_with("https://"))
            || url::Url::parse(url)
                .ok()
                .is_none_or(|parsed| parsed.host_str().is_none())
        {
            return Err(unsupported_value(
                "Provider URL must be an HTTP(S) URL with a host",
                json!({"resource":"/providers","field":"url"}),
            ));
        }
    }
    if cache.is_some() && !caches {
        return Err(unsupported_value(
            "Provider cache requires global.store_subscribe",
            json!({"resource":"/providers","field":"cache"}),
        ));
    }
    Ok(())
}

pub(super) enum Action {
    CreateNode,
    CreateGroup,
    CreateProvider,
    EditProvider(String),
    DeleteNode(String),
    DeleteProvider(String),
    DeleteGroup(String),
}

pub(super) enum Mutation {
    CreateNode {
        name: String,
        source: NodeSource,
    },
    CreateProvider(ProviderCreate),
    CreateGroup(Box<super::groups::GroupCreate>),
    EditProvider {
        id: String,
        patch: ProviderPatch,
    },
    DeleteNode(String),
    DeleteProvider(String),
    /// `geodata` holds the stored download route, in force when present.
    DeleteGroup {
        id: String,
        geodata: Option<Arc<super::geodata::Sources>>,
    },
}

pub(super) enum Completion {
    Created {
        collection: &'static str,
        id: Uuid,
        value: serde_json::Value,
    },
    EditedProvider {
        value: serde_json::Value,
        nodes_cleared: bool,
    },
    Deleted(u8),
}

impl Completion {
    pub(super) fn response(self) -> Response {
        match self {
            Self::Created {
                collection,
                id,
                value,
            } => (
                StatusCode::CREATED,
                [(header::LOCATION, format!("/api/v1/{collection}/{id}"))],
                Json(value),
            )
                .into_response(),
            Self::EditedProvider {
                value,
                nodes_cleared,
            } => Json(json!({"provider":value,"nodes_cleared":nodes_cleared})).into_response(),
            Self::Deleted(deleted) => Json(json!({"deleted":deleted})).into_response(),
        }
    }
}

pub(super) fn unsupported() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        ErrorCode::CapabilityNotSupported,
        "This resource is not managed by the writable main source",
        None,
    )
}

pub(super) fn invalid() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        ErrorCode::InvalidRequest,
        "Invalid management request",
        None,
    )
}

fn invalid_value(message: &'static str, details: serde_json::Value) -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        ErrorCode::InvalidRequest,
        message,
        None,
    )
    .with_details(details)
}

/// Details name the resource path and the rejected fields; submitted names,
/// links and URLs can hold secrets and are never echoed.
pub(super) fn unsupported_value(message: &'static str, details: serde_json::Value) -> ApiError {
    ApiError::new(
        StatusCode::UNPROCESSABLE_ENTITY,
        ErrorCode::UnsupportedValue,
        message,
        None,
    )
    .with_details(details)
}

pub(super) fn conflict() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        ErrorCode::StateConflict,
        "A resource with this name already exists",
        None,
    )
}

pub(super) fn referenced(groups: &[&String], chains: &[uuid::Uuid]) -> ApiError {
    let mut details = json!({"groups": groups});
    if !chains.is_empty() {
        details["chains"] = json!(chains);
    }
    ApiError::new(
        StatusCode::CONFLICT,
        ErrorCode::StateConflict,
        "The node is still referenced by a group or proxy chain",
        None,
    )
    .with_details(details)
}

/// What still names a group a delete would remove: rule ordinals (1-based),
/// upstream names, group ids, setting paths and provider ids, never rule text.
#[derive(serde::Serialize)]
pub(super) struct GroupReferences {
    pub(super) routing_fallback: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) routing_rules: Vec<usize>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) dns_upstreams: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) groups: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) download_routes: Vec<&'static str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(super) providers: Vec<String>,
}

impl GroupReferences {
    pub(super) fn is_empty(&self) -> bool {
        self.routing_rules.is_empty()
            && !self.routing_fallback
            && self.dns_upstreams.is_empty()
            && self.groups.is_empty()
            && self.download_routes.is_empty()
            && self.providers.is_empty()
    }
}

pub(super) fn group_referenced(references: &GroupReferences) -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        ErrorCode::StateConflict,
        "Configuration still names this group",
        None,
    )
    .with_details(serde_json::to_value(references).unwrap_or_default())
}

/// `sources` are the declaring sources' paths, masked like source listings.
pub(super) fn group_declared_more_than_once(sources: Vec<String>) -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        ErrorCode::StateConflict,
        "More than one source declares this group",
        None,
    )
    .with_details(json!({"reason":"declared_more_than_once","sources":sources}))
}

pub(super) fn group_not_source_owned() -> ApiError {
    ApiError::new(
        StatusCode::FORBIDDEN,
        ErrorCode::PermissionDenied,
        "No configuration source declares this group",
        None,
    )
    .with_details(json!({"reason":"not_source_owned"}))
}

pub(super) fn activation_error(
    stage: &'static str,
    written: Option<bool>,
    durability: Option<bool>,
    committed: Option<bool>,
    active_generation_id: Option<String>,
) -> ApiError {
    let mut details = json!({"stage":stage,"committed":committed});
    if let Some(written) = written {
        details["written"] = json!(written);
    }
    if let Some(durability) = durability {
        details["durability_confirmed"] = json!(durability);
    }
    if committed == Some(true) {
        details["active_generation_id"] = json!(active_generation_id);
    }
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        ErrorCode::TemporarilyUnavailable,
        "Managed configuration change did not complete successfully",
        None,
    )
    .with_details(details)
}

/// The management error contract: every failure carries activation details, and
/// anything but a conflict, a stale revision, a refused edit or a request-shaped
/// rejection of a create is retryable unavailability.
fn contract_error(mut error: ApiError, deleting: bool) -> ApiError {
    let stage = match error.status {
        StatusCode::PRECONDITION_FAILED => "revision_conflict",
        StatusCode::UNPROCESSABLE_ENTITY => "validation",
        StatusCode::CONFLICT => "state_conflict",
        StatusCode::NOT_FOUND => "capability",
        _ => "admission",
    };
    let keep_status = match error.status {
        StatusCode::NOT_FOUND
        | StatusCode::SERVICE_UNAVAILABLE
        | StatusCode::CONFLICT
        | StatusCode::PRECONDITION_FAILED => true,
        StatusCode::UNPROCESSABLE_ENTITY
        | StatusCode::BAD_REQUEST
        | StatusCode::PAYLOAD_TOO_LARGE
        | StatusCode::UNSUPPORTED_MEDIA_TYPE => !deleting,
        StatusCode::FORBIDDEN => error.reason() != Some(WriteRefusal::UnsafePath),
        _ => false,
    };
    if !keep_status {
        error.status = StatusCode::SERVICE_UNAVAILABLE;
        error.error.code = ErrorCode::TemporarilyUnavailable;
    }
    let details = error.error.details.get_or_insert_with(|| json!({}));
    if let Some(details) = details.as_object_mut() {
        details.entry("stage").or_insert(json!(stage));
        details.entry("written").or_insert(json!(false));
        details.entry("committed").or_insert(json!(false));
    }
    error
}

fn refuse_secret<'a>(
    secrets: &super::secrets::ListenerSecrets,
    values: impl IntoIterator<Item = &'a str>,
) -> Result<(), ApiError> {
    if values.into_iter().any(|value| secrets.contains(value)) {
        return Err(config::denied().with_reason(WriteRefusal::ListenerSecretInContent));
    }
    Ok(())
}

pub(super) async fn mutate(
    state: &Arc<NativeState>,
    action: Action,
    request: Request,
    id: &RequestId,
) -> Result<Response, ApiError> {
    if matches!(action, Action::CreateGroup)
        && let Some(WriteRefusal::WritesDisabled) = state.observation.configuration.write_refusal()
    {
        return Err(config::denied().with_reason(WriteRefusal::WritesDisabled));
    }
    state.observation.configuration.manage_admission()?;
    let deleting = matches!(
        action,
        Action::DeleteGroup(_) | Action::DeleteNode(_) | Action::DeleteProvider(_)
    );
    parse_query(request.uri(), &[], id)?;
    if !deleting {
        config::json_type(&request)?;
    }
    let body = super::body::buffered(request.into_body()).await;
    if deleting && !body.is_empty() {
        return Err(invalid());
    }
    let result = async {
        let mutation = match action {
            Action::DeleteNode(id) => Mutation::DeleteNode(id),
            Action::DeleteProvider(id) => Mutation::DeleteProvider(id),
            Action::DeleteGroup(id) => Mutation::DeleteGroup {
                id,
                geodata: state.geodata.clone(),
            },
            Action::EditProvider(id) => {
                let patch: ProviderPatch = super::body::decode(&body, invalid)?;
                if patch == ProviderPatch::default() {
                    return Err(invalid());
                }
                validate_provider_options(
                    patch.name.as_deref(),
                    patch.user_agent.as_ref().and_then(Option::as_deref),
                    patch.update_interval,
                    None,
                    patch.cache,
                    state.observation.providers.caches(),
                )?;
                refuse_secret(
                    &state.observation.configuration.current_secrets(),
                    [
                        patch.name.as_deref(),
                        patch.user_agent.as_ref().and_then(Option::as_deref),
                        patch.route.as_ref().and_then(Option::as_deref),
                    ]
                    .into_iter()
                    .flatten(),
                )?;
                Mutation::EditProvider { id, patch }
            }
            Action::CreateGroup => {
                let group: super::groups::GroupCreate = super::body::decode(&body, invalid)?;
                if group.contains_secret(&state.observation.configuration.current_secrets()) {
                    return Err(config::denied().with_reason(WriteRefusal::ListenerSecretInContent));
                }
                Mutation::CreateGroup(Box::new(group))
            }
            Action::CreateNode => {
                let input: NodeCreate = super::body::decode(&body, invalid)?;
                if !(1..=64).contains(&input.name.chars().count()) {
                    return Err(invalid_value(
                        "Node name must be 1 to 64 characters",
                        json!({"resource":"/nodes","field":"name"}),
                    ));
                }
                let source = match (input.link, input.hops) {
                    (Some(link), None) => {
                        if !(1..=8192).contains(&link.chars().count()) {
                            return Err(invalid_value(
                                "Node share link must be 1 to 8192 characters",
                                json!({"resource":"/nodes","field":"link"}),
                            ));
                        }
                        NodeSource::Link(link)
                    }
                    (None, Some(hops)) => {
                        if !(2..=honk_config::node::MAX_CHAIN_HOPS).contains(&hops.len())
                            || hops.iter().any(String::is_empty)
                        {
                            return Err(invalid_value(
                                "A proxy chain must have two to four nonempty hops",
                                json!({"resource":"/nodes","field":"hops"}),
                            ));
                        }
                        NodeSource::Hops(hops)
                    }
                    (None, None) => {
                        return Err(invalid_value(
                            "A share link or chain hops are required",
                            json!({"field":"link","kind":"missing"}),
                        ));
                    }
                    (Some(_), Some(_)) => {
                        return Err(invalid_value(
                            "Specify exactly one of link and hops",
                            json!({"fields":["link","hops"]}),
                        ));
                    }
                };
                let secrets = state.observation.configuration.current_secrets();
                let source_values = match &source {
                    NodeSource::Link(link) => std::slice::from_ref(link),
                    NodeSource::Hops(hops) => hops.as_slice(),
                };
                refuse_secret(
                    &secrets,
                    std::iter::once(input.name.as_str())
                        .chain(source_values.iter().map(String::as_str)),
                )?;
                Mutation::CreateNode {
                    name: input.name,
                    source,
                }
            }
            Action::CreateProvider => {
                let input: ProviderCreate = super::body::decode(&body, invalid)?;
                if input.kind != "subscription" {
                    return Err(invalid_value(
                        "Provider kind must be subscription",
                        json!({"resource":"/providers","field":"kind","allowed":["subscription"]}),
                    ));
                }
                validate_provider_options(
                    Some(&input.name),
                    input.user_agent.as_deref(),
                    input.update_interval,
                    Some(&input.url),
                    input.cache,
                    state.observation.providers.caches(),
                )?;
                refuse_secret(
                    &state.observation.configuration.current_secrets(),
                    [
                        Some(input.name.as_str()),
                        Some(input.url.as_str()),
                        input.user_agent.as_deref(),
                        input.route.as_deref(),
                    ]
                    .into_iter()
                    .flatten(),
                )?;
                Mutation::CreateProvider(input)
            }
        };
        let completion = state
            .observation
            .configuration
            .manage(
                mutation,
                Arc::clone(&state.observation.core.catalog),
                Arc::clone(&state.alive_set),
            )
            .await?;
        Ok(completion.response())
    }
    .await;
    result.map_err(|error| contract_error(error, deleting))
}
