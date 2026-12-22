//! Bounded native DNS diagnostics and Exact cache control.

use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Weak},
    time::{Duration, SystemTime},
};

use axum::{
    body::Body,
    extract::{Query, Request},
    http::{StatusCode, Uri, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{
    ApiError, ErrorCode, NativeState, error, full_detail, invalid_query, secrets::ListenerSecrets,
    timestamp, types::RequestId,
};
use crate::dns::service::name_resolution::diagnostic::{
    DiagnosticError, DiagnosticFailure, DiagnosticOptions, DiagnosticTarget,
};
use crate::observe::{DnsRecorder, flows::FlowStore};
use honk_dns::{executor::CacheAccess, outcome::RouteSource, query::IngressProfile};

#[derive(Serialize)]
struct RequestRoute<'a> {
    source: &'a RouteSource,
    rule: (),
}

mod cache;
pub(super) mod log;
mod records;
pub(super) mod rules;
#[cfg(test)]
mod tests;
pub(super) mod upstreams;

pub(crate) use rules::capability as rules_capability;

pub(super) const MAX_RESPONSE_BYTES: usize = 262_144;
const MAX_QUERY_TYPES: usize = 8;
const QUERY_TIMEOUT: Duration = Duration::from_secs(10);
const TYPES: &[u16] = &[1, 2, 5, 6, 12, 15, 16, 28, 33, 64, 65, 257];

pub(super) fn stats(state: &NativeState, uri: &Uri, id: &RequestId) -> Result<Response, ApiError> {
    super::parse_query(uri, &[], id)?;
    let delta = crate::stats::dns::dns_snapshot().delta(state.dns_baseline);
    Ok(axum::Json(json!({
        "observed_at": timestamp(SystemTime::now()),
        "counter_since": timestamp(state.dns_counter_since),
        "counters": {
            "cache_hit": delta.cache_hit.to_string(),
            "cache_miss": delta.cache_miss.to_string(),
            "cache_stale": delta.cache_stale.to_string(),
            "singleflight_cancel": delta.singleflight_cancel.to_string(),
            "singleflight_retry": delta.singleflight_retry.to_string(),
            "singleflight_rejected": delta.singleflight_rejected.to_string(),
            "singleflight_amplification_avoided": delta.singleflight_amplification_avoided.to_string(),
            "persistence_drop": delta.persistence_drop.to_string(),
            "persistence_flush_failure": delta.persistence_flush_failure.to_string(),
            "runtime_retirement_timeout": delta.runtime_retirement_timeout.to_string(),
            "runtime_forced_close": delta.runtime_forced_close.to_string(),
            "transport_init": delta.transport_init.to_string(),
            "transport_reset": delta.transport_reset.to_string(),
            "socket_admission_refused": delta.socket_admission_refused.to_string(),
            "socket_admission_timeout": delta.socket_admission_timeout.to_string(),
            "proxy_admission_timeout": delta.proxy_admission_timeout.to_string(),
            "pressure_retired_udp_pool": delta.pressure_retired_udp_pool.to_string(),
            "pressure_retired_transport": delta.pressure_retired_transport.to_string(),
            "projection_stale_generation": delta.projection_stale_generation.to_string(),
            "projection_write_failure": delta.projection_write_failure.to_string(),
            "projection_retry": delta.projection_retry.to_string(),
            "outcome_positive": delta.outcome_positive.to_string(),
            "outcome_nodata": delta.outcome_nodata.to_string(),
            "outcome_nxdomain": delta.outcome_nxdomain.to_string(),
            "outcome_servfail": delta.outcome_servfail.to_string(),
            "outcome_rejected": delta.outcome_rejected.to_string(),
            "outcome_error": delta.outcome_error.to_string(),
        },
    }))
    .into_response())
}

fn elapsed_ms(elapsed: Duration) -> u64 {
    elapsed.as_millis().min(u128::from(super::MAX_SAFE_UINT)) as u64
}

pub(crate) struct DnsApi {
    rate: super::security::RequestRate,
    snapshots: tokio::sync::Mutex<VecDeque<cache::Snapshot>>,
    log_allowed: bool,
    pub(crate) recorder: Arc<DnsRecorder>,
}

impl DnsApi {
    pub(crate) fn new(instance_id: String, recording: bool, flows: Weak<FlowStore>) -> Self {
        Self {
            log_allowed: recording,
            recorder: Arc::new(DnsRecorder::new(instance_id, flows, recording)),
            rate: super::security::RequestRate::new(),
            snapshots: tokio::sync::Mutex::new(VecDeque::new()),
        }
    }

    pub(crate) fn query_capability(&self) -> Value {
        json!({"available":true,"record_types":TYPES.iter().map(|&value| records::record_type(value)).collect::<Vec<_>>(),
            "limits":{"max_types_per_request":MAX_QUERY_TYPES,"query_timeout_ms":QUERY_TIMEOUT.as_millis(),"max_response_bytes":MAX_RESPONSE_BYTES,
            "per_principal_requests_per_minute":super::security::REQUESTS_PER_MINUTE,"global_requests_per_minute":super::security::REQUESTS_PER_MINUTE}})
    }
    pub(crate) fn cache_capability(&self) -> Value {
        json!({"available":true,"read":true,"delete_entry":true,"delete_name":true,"flush":true,"entry_kinds":["positive","negative"]})
    }
}

pub(super) fn validate_name(name: &str) -> bool {
    if name == "." {
        return true;
    }
    let name = name.strip_suffix('.').unwrap_or(name);
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == b'-' || ch == b'_')
        })
}

fn canonical_name(name: &str, id: &RequestId) -> Result<String, ApiError> {
    if !validate_name(name) {
        return Err(invalid_query(id));
    }
    if name == "." {
        return Ok(name.to_owned());
    }
    Ok(format!(
        "{}.",
        name.trim_end_matches('.').to_ascii_lowercase()
    ))
}

fn parameters(
    uri: &Uri,
    allowed: &[&str],
    id: &RequestId,
) -> Result<(HashMap<String, String>, Vec<u16>), ApiError> {
    let Query(pairs) =
        Query::<Vec<(String, String)>>::try_from_uri(uri).map_err(|_| invalid_query(id))?;
    let mut values = HashMap::new();
    let mut types = Vec::new();
    for (key, value) in pairs {
        if !allowed.contains(&key.as_str()) {
            return Err(invalid_query(id));
        }
        if key == "type" {
            let qtype = records::parse_type(&value).ok_or_else(|| invalid_query(id))?;
            if types.contains(&qtype) {
                return Err(invalid_query(id));
            }
            types.push(qtype);
        } else if values.insert(key, value).is_some() {
            return Err(invalid_query(id));
        }
    }
    Ok((values, types))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QueryBody {
    domain: String,
    #[serde(rename = "type")]
    types: Option<Vec<String>>,
    #[serde(default, deserialize_with = "target_name")]
    upstream: Option<String>,
    #[serde(default, deserialize_with = "target_name")]
    resolver: Option<String>,
    cache_mode: Option<String>,
}

fn target_name<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    let mut name = String::deserialize(d)?;
    if name.is_empty() {
        return Err(serde::de::Error::custom("empty DNS target"));
    }
    name.make_ascii_lowercase();
    Ok(Some(name))
}

pub(super) async fn query(
    state: &NativeState,
    request: Request,
    id: &RequestId,
) -> Result<Response, ApiError> {
    let (values, _) = parameters(request.uri(), &["detail"], id)?;
    let full = full_detail(&values, id)?;
    super::config::json_type(&request)?;
    let bytes = super::body::buffered(request.into_body()).await;
    if bytes.len() > 4096 {
        return Err(error(
            StatusCode::PAYLOAD_TOO_LARGE,
            ErrorCode::RequestTooLarge,
            "DNS query body is too large",
            id,
        ));
    }
    let invalid = || {
        error(
            StatusCode::BAD_REQUEST,
            ErrorCode::InvalidRequest,
            "Invalid DNS query body",
            id,
        )
    };
    let body: QueryBody = super::body::decode(&bytes, invalid)?;
    let domain = canonical_name(&body.domain, id).map_err(|_| invalid())?;
    let names = body.types.unwrap_or_else(|| vec!["A".into()]);
    let mut types = Vec::with_capacity(names.len());
    for name in &names {
        let qtype = records::parse_type(name).ok_or_else(invalid)?;
        if types.contains(&qtype) {
            return Err(invalid());
        }
        types.push(qtype);
    }
    if types.is_empty() {
        return Err(invalid());
    }
    if types.len() > MAX_QUERY_TYPES {
        return Err(error(
            StatusCode::PAYLOAD_TOO_LARGE,
            ErrorCode::RequestTooLarge,
            "Too many DNS record types",
            id,
        ));
    }
    if types.iter().any(|value| !TYPES.contains(value)) {
        return Err(error(
            StatusCode::UNPROCESSABLE_ENTITY,
            ErrorCode::UnsupportedValue,
            "Unsupported DNS record type",
            id,
        ));
    }
    let cache_mode = body.cache_mode.as_deref().unwrap_or("normal");
    if body.upstream.is_some() && body.resolver.is_some() {
        return Err(invalid());
    }
    let options = DiagnosticOptions {
        cache: match cache_mode {
            "normal" => CacheAccess::Normal,
            "bypass" => CacheAccess::Bypass,
            _ => return Err(invalid()),
        },
        target: match (body.upstream, body.resolver) {
            (Some(name), _) => Some(DiagnosticTarget::Upstream(name)),
            (_, Some(name)) => Some(DiagnosticTarget::Resolver(name)),
            _ => None,
        },
    };
    state.require_running().map_err(|_| unavailable(id))?;
    state.observation.dns.rate.admit(id)?;
    let query_time = timestamp(SystemTime::now());
    let results = state
        .dns
        .diagnostic(
            &domain,
            &types,
            &options,
            tokio::time::Instant::now() + QUERY_TIMEOUT,
        )
        .await
        .map_err(|error| match error {
            DiagnosticError::UnknownTarget => error_response_target(id),
            DiagnosticError::Unavailable => unavailable(id),
        })?;
    let mut budget = MAX_RESPONSE_BYTES.saturating_sub(4096);
    let mut rows = Vec::with_capacity(results.len());
    for result in results {
        let question =
            records::question(&result.query, IngressProfile::Api).map_err(|_| unavailable(id))?;
        let mut row = json!({"type": question.rtype, "question": question, "elapsed_ms": elapsed_ms(result.elapsed)});
        match result.outcome {
            Ok(outcome) => {
                let cached = outcome.is_cached();
                row["cached"] = json!(cached);
                row["resolver"] = json!(match (&options.target, outcome.request_source) {
                    (Some(DiagnosticTarget::Resolver(name)), RouteSource::Forced) => name.as_str(),
                    _ => outcome.answer.resolver.as_ref(),
                });
                row["cache_entry_id"] = json!(
                    outcome
                        .answer
                        .fresh
                        .revision
                        .map(|rev| state.dns.cache().entry_id(rev))
                );
                row["upstream"] = json!(if cached {
                    None
                } else {
                    outcome.final_upstream()
                });
                row["route"] = json!(RequestRoute {
                    source: &outcome.request_source,
                    rule: ()
                });
                row["status"] = json!(records::status(&outcome.rendered));
                if full {
                    row["answers"] = json!(
                        records::project(
                            &result.query,
                            &outcome.rendered,
                            IngressProfile::Api,
                            &mut budget
                        )
                        .map_err(|_| unavailable(id))?
                    );
                }
            }
            Err(failure) => {
                row["cached"] = json!(false);
                row["cache_entry_id"] = Value::Null;
                row["resolver"] = Value::Null;
                row["upstream"] = Value::Null;
                row["route"] = json!(RequestRoute {
                    source: &result.route,
                    rule: (),
                });
                row["status"] = json!(match failure {
                    DiagnosticFailure::Timeout => "TIMEOUT",
                    DiagnosticFailure::Refused => "REFUSED",
                    DiagnosticFailure::Error => "ERROR",
                });
                if full {
                    row["answers"] = json!([]);
                }
            }
        }
        rows.push(row);
    }
    bounded_response(
        state,
        &json!({"domain": domain, "cache_mode": cache_mode, "query_time": query_time, "results": rows}),
        id,
    )
}

fn error_response_target(id: &RequestId) -> ApiError {
    error(
        StatusCode::UNPROCESSABLE_ENTITY,
        ErrorCode::UnsupportedValue,
        "Unknown configured DNS target",
        id,
    )
}

fn unavailable(id: &RequestId) -> ApiError {
    error(
        StatusCode::SERVICE_UNAVAILABLE,
        ErrorCode::TemporarilyUnavailable,
        "DNS observation is temporarily unavailable",
        id,
    )
    .with_retry_after(1)
}

fn bounded_response(
    state: &NativeState,
    value: &impl Serialize,
    id: &RequestId,
) -> Result<Response, ApiError> {
    let secrets = state.observation.configuration.current_secrets();
    json_response(value, MAX_RESPONSE_BYTES, &secrets, id)
}
fn json_response(
    value: &impl Serialize,
    cap: usize,
    secrets: &ListenerSecrets,
    id: &RequestId,
) -> Result<Response, ApiError> {
    let mut value = serde_json::to_value(value).map_err(|_| unavailable(id))?;
    secrets.mask_value(&mut value);
    let bytes = super::body::serialize_bounded(&value, cap).map_err(|_| unavailable(id))?;
    Ok((
        [(header::CONTENT_TYPE, "application/json")],
        Body::from(bytes),
    )
        .into_response())
}

pub(super) async fn cache(
    state: &NativeState,
    uri: &Uri,
    id: &RequestId,
) -> Result<Response, ApiError> {
    cache::serve(state, uri, id).await
}
pub(super) async fn log(
    state: &NativeState,
    uri: &Uri,
    id: &RequestId,
) -> Result<Response, ApiError> {
    log::serve(state, uri, id).await
}

async fn empty_body(request: Request, allow_object: bool, id: &RequestId) -> Result<(), ApiError> {
    let json_type = super::config::json_type(&request);
    let body = super::body::buffered(request.into_body()).await;
    if body.is_empty() {
        return Ok(());
    }
    if !allow_object {
        return Err(invalid_query(id));
    }
    json_type?;
    super::body::no_inputs(&body, || invalid_query(id))
}

pub(super) async fn delete_name(
    state: &NativeState,
    request: Request,
    id: &RequestId,
) -> Result<Response, ApiError> {
    let (values, types) = parameters(request.uri(), &["name", "type"], id)?;
    let name = canonical_name(values.get("name").ok_or_else(|| invalid_query(id))?, id)?;
    empty_body(request, false, id).await?;
    let result = state
        .dns
        .invalidate_cache((name, types).into())
        .await
        .map_err(|_| unavailable(id))?;
    bounded_response(
        state,
        &json!({"matched":result.deleted,"deleted":result.deleted}),
        id,
    )
}

pub(super) async fn delete_entry(
    state: &NativeState,
    entry_id: &str,
    request: Request,
    id: &RequestId,
) -> Result<Response, ApiError> {
    parameters(request.uri(), &[], id)?;
    empty_body(request, false, id).await?;
    let result = state
        .dns
        .invalidate_cache(entry_id.into())
        .await
        .map_err(|_| unavailable(id))?;
    bounded_response(state, &json!({"deleted":result.deleted}), id)
}

pub(super) async fn flush(
    state: &NativeState,
    request: Request,
    id: &RequestId,
) -> Result<Response, ApiError> {
    parameters(request.uri(), &[], id)?;
    empty_body(request, true, id).await?;
    let result = state
        .dns
        .invalidate_cache(crate::dns::service::cache_control::CacheInvalidation::All)
        .await
        .map_err(|_| unavailable(id))?;
    bounded_response(
        state,
        &json!({"matched":result.deleted,"deleted":result.deleted}),
        id,
    )
}
