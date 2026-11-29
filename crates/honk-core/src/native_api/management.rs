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

use super::{ApiError, ErrorCode, NativeState, config, parse_query, types::RequestId};

/// One year, the contract's ceiling for `update_interval`.
const MAX_UPDATE_INTERVAL: u64 = 365 * 24 * 60 * 60;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NodeCreate {
    name: String,
    #[serde(default, deserialize_with = "present")]
    link: Option<String>,
    #[serde(default, deserialize_with = "present")]
    hops: Option<Vec<String>>,
}

fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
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
}

impl ProviderCreate {
    pub(super) fn options(&self) -> honk_config::parser::source_edit::SubscriptionOptions<'_> {
        honk_config::parser::source_edit::SubscriptionOptions {
            update_interval: self.update_interval,
            user_agent: self.user_agent.as_deref(),
            cache: self.cache,
        }
    }
}

#[derive(Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct ProviderPatch {
    #[serde(default, deserialize_with = "present")]
    pub(super) name: Option<String>,
    #[serde(default, deserialize_with = "present")]
    pub(super) user_agent: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    pub(super) update_interval: Option<u64>,
    #[serde(default, deserialize_with = "present")]
    pub(super) cache: Option<bool>,
}

fn provider_field_error(message: &'static str, field: &str) -> ApiError {
    invalid_value(message, json!({"resource":"/providers", "field":field}))
}

fn validate_provider_options(
    name: Option<&str>,
    user_agent: Option<&str>,
    interval: Option<u64>,
) -> Result<(), ApiError> {
    if name.is_some_and(|name| {
        !(1..=64).contains(&name.chars().count()) || name.chars().any(char::is_control)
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
    Ok(())
}

pub(super) enum Action {
    CreateNode,
    CreateProvider,
    EditProvider(String),
    Delete(Mutation),
}

pub(super) enum Mutation {
    CreateNode { name: String, source: NodeSource },
    CreateProvider(ProviderCreate),
    EditProvider { id: String, patch: ProviderPatch },
    DeleteNode(String),
    DeleteProvider(String),
}

impl Mutation {
    pub(super) fn deleting(&self) -> bool {
        matches!(self, Self::DeleteNode(_) | Self::DeleteProvider(_))
    }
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
/// anything but a conflict, a stale revision or a request-shaped rejection of a
/// create is retryable unavailability.
fn contract_error(mut error: ApiError, deleting: bool) -> ApiError {
    let stage = match error.status {
        StatusCode::PRECONDITION_FAILED => "revision_conflict",
        StatusCode::UNPROCESSABLE_ENTITY => "validation",
        StatusCode::CONFLICT => "state_conflict",
        StatusCode::NOT_FOUND => "capability",
        _ => "admission",
    };
    let unsafe_path = error
        .error
        .details
        .as_ref()
        .and_then(|details| details.get("reason"))
        .and_then(serde_json::Value::as_str)
        == Some("unsafe_path");
    if !matches!(
        error.status,
        StatusCode::NOT_FOUND
            | StatusCode::SERVICE_UNAVAILABLE
            | StatusCode::CONFLICT
            | StatusCode::PRECONDITION_FAILED
    ) && (deleting
        || (!matches!(
            error.status,
            StatusCode::UNPROCESSABLE_ENTITY
                | StatusCode::BAD_REQUEST
                | StatusCode::PAYLOAD_TOO_LARGE
                | StatusCode::UNSUPPORTED_MEDIA_TYPE
        ) && !(error.status == StatusCode::FORBIDDEN && !unsafe_path)))
    {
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

pub(super) async fn mutate(
    state: &Arc<NativeState>,
    action: Action,
    request: Request,
    id: &RequestId,
) -> Result<Response, ApiError> {
    state.observation.configuration.manage_admission()?;
    let deleting = matches!(action, Action::Delete(_));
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
            Action::Delete(mutation) => mutation,
            Action::EditProvider(id) => {
                let patch: ProviderPatch = super::body::decode(&body, invalid)?;
                if patch == ProviderPatch::default() {
                    return Err(invalid());
                }
                validate_provider_options(
                    patch.name.as_deref(),
                    patch.user_agent.as_ref().and_then(Option::as_deref),
                    patch.update_interval,
                )?;
                if patch.cache.is_some() && !state.observation.providers.caches() {
                    return Err(unsupported_value(
                        "Provider cache requires global.store_subscribe",
                        json!({"resource":"/providers","field":"cache"}),
                    ));
                }
                Mutation::EditProvider { id, patch }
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
                )?;
                if !(1..=4096).contains(&input.url.chars().count()) {
                    return Err(provider_field_error(
                        "Provider URL must be 1 to 4096 characters",
                        "url",
                    ));
                }
                if !(input.url.starts_with("http://") || input.url.starts_with("https://"))
                    || reqwest::Url::parse(&input.url)
                        .ok()
                        .is_none_or(|url| url.host_str().is_none())
                {
                    return Err(unsupported_value(
                        "Provider URL must be an HTTP(S) URL with a host",
                        json!({"resource":"/providers","field":"url"}),
                    ));
                }
                if input.cache.is_some() && !state.observation.providers.caches() {
                    return Err(unsupported_value(
                        "Provider cache requires global.store_subscribe",
                        json!({"resource":"/providers","field":"cache"}),
                    ));
                }
                Mutation::CreateProvider(input)
            }
        };
        let completion = state
            .observation
            .configuration
            .manage(
                mutation,
                Arc::clone(&state.observation.core.catalog),
                Arc::clone(&state.group_manager),
                Arc::clone(&state.alive_set),
            )
            .await?;
        Ok(completion.response())
    }
    .await;
    result.map_err(|error| contract_error(error, deleting))
}
