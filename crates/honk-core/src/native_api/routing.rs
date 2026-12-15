//! Generation-pinned, non-publishing routing inspection.

use std::{
    net::IpAddr,
    time::{Duration, Instant, SystemTime},
};

use axum::{
    Json,
    extract::Request,
    http::{StatusCode, Uri},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

mod simulation;
use simulation::TraceError;

use crate::{
    observe::{
        rules::{RuleEvaluation, rule_evaluation, rule_id},
        timestamp,
    },
    routing::{PredicateInput, Router},
};

use super::{
    ApiError, ErrorCode, NativeState, catalog::snapshot_unavailable, error, parse_query,
    security::REQUESTS_PER_MINUTE, types::RequestId,
};

/// Bounds each list, including its fallback.
pub(super) const MAX_RULES: usize = 4096;
/// Floor of the trace step limit, which grows with the loaded policy like `max_rules`.
const MIN_STEPS: usize = 4096;
const TIMEOUT: Duration = Duration::from_secs(5);

/// Never below the running policy's cost, so every accepted policy can be traced whole.
fn max_steps(router: &Router) -> usize {
    MIN_STEPS.max(router.trace_steps())
}

pub(crate) fn trace_capability(router: &Router) -> Value {
    json!({"available":true,"resolve_modes":["none"],"max_addresses":1,
        "max_rule_steps":max_steps(router),"timeout_ms":TIMEOUT.as_millis(),
        "per_principal_requests_per_minute":REQUESTS_PER_MINUTE,"global_requests_per_minute":REQUESTS_PER_MINUTE})
}

/// Never below the running dictionary, fallback included, so it is always served whole.
pub(crate) fn rules_capability(router: &Router) -> Value {
    json!({"available":true,"max_rules":MAX_RULES.max(router.route_count() + 1)})
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TraceRequest {
    input: TraceInput,
    #[serde(default)]
    resolve: Resolve,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Resolve {
    #[default]
    None,
    Live,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Network {
    Tcp,
    Udp,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TraceInput {
    network: Network,
    domain: Option<String>,
    dst_ip: Option<IpAddr>,
    dst_port: u16,
    src_ip: Option<IpAddr>,
    src_port: Option<u16>,
    pname: Option<String>,
    dscp: Option<u8>,
    #[serde(rename = "mark")]
    _mark: Option<u32>,
}

impl TraceInput {
    fn validate(&self, id: &RequestId) -> Result<(), ApiError> {
        if self.dst_port == 0
            || self.src_port == Some(0)
            || self.dscp.is_some_and(|v| v > 63)
            || self
                .domain
                .as_deref()
                .is_some_and(|name| !super::dns::validate_name(name))
            || (self.domain.is_none() && self.dst_ip.is_none())
        {
            return Err(invalid(id));
        }
        Ok(())
    }

    fn predicates(&self) -> PredicateInput<'_> {
        PredicateInput {
            domain: self.domain.as_deref(),
            dst_ip: self.dst_ip,
            dst_port: Some(self.dst_port),
            src_ip: self.src_ip,
            src_port: self.src_port,
            protocol: match self.network {
                Network::Tcp => "tcp",
                Network::Udp => "udp",
            },
            process_name: self.pname.as_deref(),
            mac: None,
            dscp: self.dscp,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub(crate) struct RuleSource {
    file: String,
    #[serde(flatten)]
    declaration: super::config::DeclarationSource,
    line: usize,
    column: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    byte_span: Option<std::ops::Range<usize>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    segments: Vec<std::ops::Range<usize>>,
}

/// Split an accepted rule location into its public source and its expression.
pub(crate) fn located(
    super::config::LocatedRule {
        declaration,
        file,
        byte_span,
        segments,
        expression,
    }: super::config::LocatedRule,
) -> (RuleSource, String) {
    (
        RuleSource {
            file,
            line: declaration.span.start_line,
            column: declaration.span.start_column,
            declaration,
            byte_span,
            segments,
        },
        expression,
    )
}

fn decimal_u64<S: serde::Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(value)
}

#[derive(Debug, Serialize)]
pub(crate) struct RoutingRule {
    pub(crate) rule_id: String,
    pub(crate) index: usize,
    pub(crate) expression: String,
    pub(crate) outbound: String,
    pub(crate) must: bool,
    #[serde(serialize_with = "decimal_u64")]
    pub(crate) upload_bytes: u64,
    #[serde(serialize_with = "decimal_u64")]
    pub(crate) download_bytes: u64,
    pub(crate) source: Option<RuleSource>,
    pub(crate) kind: &'static str,
}

#[derive(Debug, Serialize)]
pub(crate) struct RuleFallback {
    pub(crate) outbound: String,
    pub(crate) source: Option<RuleSource>,
}

#[derive(Debug, Serialize)]
pub(crate) struct RuleList {
    pub(crate) generation_id: String,
    pub(crate) rules: Vec<RoutingRule>,
    pub(crate) fallback: RuleFallback,
    fallback_anchor: Option<Value>,
}

#[derive(Debug, Serialize)]
pub(crate) struct RoutingEvaluation {
    pub(crate) dst_ip: Option<IpAddr>,
    pub(crate) decision: &'static str,
    pub(crate) outbound: Option<String>,
    pub(crate) missing_inputs: Vec<&'static str>,
    pub(crate) rules: Vec<RuleEvaluation>,
}

#[derive(Debug, Serialize)]
pub(crate) struct RoutingTraceResponse {
    pub(crate) mode: &'static str,
    pub(crate) instance_id: String,
    pub(crate) generation_id: String,
    pub(crate) observed_at: String,
    pub(crate) evaluations: Vec<RoutingEvaluation>,
    pub(crate) dns: Vec<Value>,
}

async fn evaluate_current(
    state: &NativeState,
    input: &TraceInput,
    deadline: Instant,
    id: &RequestId,
) -> Result<(RoutingEvaluation, u64), ApiError> {
    tokio::time::timeout_at(deadline.into(), async {
        let _backend = state.backend.read().await;
        let published = state.published.load();
        let router = &published.router;
        let generation = published.generation;
        let mut evaluation = evaluate(router, &state.instance_id, generation, input, deadline, id)?;
        for (evaluated, compiled) in evaluation.rules.iter_mut().zip(router.compiled_routes()) {
            check_deadline(deadline, id)?;
            if let Some(source) = state
                .observation
                .configuration
                .rule_source(Some(compiled.source_index))
                && !source.expression.is_empty()
            {
                evaluated.expression = source.expression;
            }
        }
        check_deadline(deadline, id)?;
        Ok((evaluation, generation))
    })
    .await
    .map_err(|_| snapshot_unavailable(id))?
}

pub(super) async fn trace(
    state: &NativeState,
    request: Request,
    id: &RequestId,
) -> Result<Response, ApiError> {
    let deadline = Instant::now() + TIMEOUT;
    parse_query(request.uri(), &[], id)?;
    super::config::json_type(&request)?;
    let bytes = super::body::buffered(request.into_body()).await;
    let request: TraceRequest = super::body::decode(&bytes, || invalid(id))?;
    request.input.validate(id)?;
    if matches!(request.resolve, Resolve::Live)
        && (request.input.domain.is_none() || request.input.dst_ip.is_some())
    {
        return Err(invalid(id));
    }
    if !matches!(request.resolve, Resolve::None) {
        return Err(error(
            StatusCode::UNPROCESSABLE_ENTITY,
            ErrorCode::UnsupportedValue,
            "Live routing resolution is not supported",
            id,
        ));
    }
    state.observation.trace_rate.admit(id)?;
    let (evaluation, generation) = evaluate_current(state, &request.input, deadline, id).await?;
    let response = RoutingTraceResponse {
        mode: "simulation",
        instance_id: state.instance_id.clone(),
        generation_id: format!("{}:{generation}", state.instance_id),
        observed_at: timestamp(SystemTime::now()),
        evaluations: vec![evaluation],
        dns: Vec::new(),
    };
    Ok(Json(super::config::administrative_projection(
        state,
        json!(response),
    )?)
    .into_response())
}

pub(super) async fn rules(
    state: &NativeState,
    uri: &Uri,
    id: &RequestId,
) -> Result<Response, ApiError> {
    parse_query(uri, &[], id)?;
    let deadline = Instant::now() + TIMEOUT;
    let (mut result, generation, slot_count) = tokio::time::timeout_at(deadline.into(), async {
        let _backend = state.backend.read().await;
        let published = state.published.load();
        let router = &published.router;
        let generation = published.generation;
        let slot_count = router.route_count() + 1;
        let mut result = dictionary(
            router,
            &state.instance_id,
            generation,
            deadline,
            id,
            |index| {
                state
                    .observation
                    .configuration
                    .rule_source(index)
                    .map(located)
            },
        )?;
        result.fallback_anchor = state
            .observation
            .configuration
            .fallback_anchor(|i| i.routing.fallback_anchor);
        Ok::<_, ApiError>((result, generation, slot_count))
    })
    .await
    .map_err(|_| snapshot_unavailable(id))??;
    let tracker = std::sync::Arc::clone(&state.tracker);
    let bytes = tokio::time::timeout_at(
        deadline.into(),
        tokio::task::spawn_blocking(move || {
            tracker.rule_traffic_snapshot(generation, slot_count, deadline)
        }),
    )
    .await
    .map_err(|_| snapshot_unavailable(id))?
    .map_err(|_| snapshot_unavailable(id))?
    .ok_or_else(|| snapshot_unavailable(id))?;
    for (rule, (up, down)) in result.rules.iter_mut().zip(bytes) {
        rule.upload_bytes = up;
        rule.download_bytes = down;
    }
    Ok(Json(super::config::administrative_projection(
        state,
        json!(result),
    )?)
    .into_response())
}

fn dictionary(
    router: &Router,
    instance: &str,
    generation: u64,
    deadline: Instant,
    id: &RequestId,
    source: impl Fn(Option<usize>) -> Option<(RuleSource, String)>,
) -> Result<RuleList, ApiError> {
    let mut rules = Vec::with_capacity(router.route_count() + 1);
    for (index, compiled) in router
        .compiled_routes()
        .iter()
        .map(Some)
        .chain([None])
        .enumerate()
    {
        check_deadline(deadline, id)?;
        let (source, expression) = source(compiled.map(|r| r.source_index)).unzip();
        let action = compiled.map_or(router.fallback(), |r| &r.action);
        rules.push(RoutingRule {
            rule_id: rule_id(instance, generation, compiled.map(|r| r.id)),
            index,
            expression: expression.filter(|s| !s.is_empty()).unwrap_or_else(|| {
                compiled.map_or_else(
                    || crate::observe::rules::fallback_expression(router),
                    crate::routing::CompiledRoute::expression,
                )
            }),
            outbound: action.outbound.clone(),
            must: action.must,
            upload_bytes: 0,
            download_bytes: 0,
            source,
            kind: if compiled.is_some() {
                "rule"
            } else {
                "fallback"
            },
        });
    }
    check_deadline(deadline, id)?;
    Ok(RuleList {
        generation_id: format!("{instance}:{generation}"),
        fallback: RuleFallback {
            outbound: router.fallback().outbound.clone(),
            source: rules.last().and_then(|r| r.source.clone()),
        },
        fallback_anchor: None,
        rules,
    })
}

fn evaluate(
    router: &Router,
    instance: &str,
    generation: u64,
    input: &TraceInput,
    deadline: Instant,
    id: &RequestId,
) -> Result<RoutingEvaluation, ApiError> {
    let evaluation = router
        .simulate(input.predicates(), max_steps(router), deadline)
        .map_err(|e| match e {
            TraceError::Steps => too_large(id),
            TraceError::Deadline => unavailable(id),
        })?;
    let mut missing_inputs = Vec::new();
    let mut rules = Vec::with_capacity(evaluation.rules.len());
    for (index, evaluated) in evaluation.rules.iter().enumerate() {
        check_deadline(deadline, id)?;
        let rule = rule_evaluation::<false>(instance, generation, router, index, evaluated);
        for name in &rule.missing_inputs {
            if !missing_inputs.contains(name) {
                missing_inputs.push(*name);
            }
        }
        rules.push(rule);
    }
    check_deadline(deadline, id)?;
    Ok(RoutingEvaluation {
        dst_ip: input.dst_ip,
        decision: if evaluation.outbound.is_some() {
            "determinate"
        } else {
            "indeterminate"
        },
        outbound: evaluation.outbound.map(str::to_owned),
        missing_inputs,
        rules,
    })
}

fn check_deadline(deadline: Instant, id: &RequestId) -> Result<(), ApiError> {
    simulation::check_deadline(deadline).map_err(|_| unavailable(id))
}
fn invalid(id: &RequestId) -> ApiError {
    error(
        StatusCode::BAD_REQUEST,
        ErrorCode::InvalidRequest,
        "Invalid routing trace input",
        id,
    )
}
fn too_large(id: &RequestId) -> ApiError {
    error(
        StatusCode::PAYLOAD_TOO_LARGE,
        ErrorCode::RequestTooLarge,
        "Routing trace exceeds its step limit",
        id,
    )
}
fn unavailable(id: &RequestId) -> ApiError {
    error(
        StatusCode::SERVICE_UNAVAILABLE,
        ErrorCode::TemporarilyUnavailable,
        "Routing inspection timed out",
        id,
    )
    .with_retry_after(1)
}

#[cfg(test)]
mod tests;
