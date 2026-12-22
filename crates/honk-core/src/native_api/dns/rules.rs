//! Read-only DNS routing rules of the running generation.

use std::time::{Duration, Instant};

use axum::{
    Json,
    http::Uri,
    response::{IntoResponse, Response},
};
use honk_config::dns::{
    DnsCond, DnsConfig, DnsDomainMatcher, DnsRequestAction, DnsResponseAction, DnsTagMatcher,
    pipeline::{RuleTable, StageExpr},
};
use honk_config::parser::source_edit::{RuleSourceList, SourceIndex};
use serde::Serialize;
use serde_json::{Value, json};

use super::super::{
    ApiError, NativeState,
    catalog::snapshot_unavailable,
    parse_query,
    routing::{MAX_RULES, RuleSource},
    types::RequestId,
};

const TIMEOUT: Duration = Duration::from_secs(5);

fn responses(stages: &[StageExpr]) -> impl Iterator<Item = &RuleTable> {
    stages.iter().filter_map(|s| match s {
        StageExpr::Response(table) => Some(table),
        _ => None,
    })
}

pub(crate) fn capability(dns: &DnsConfig) -> Value {
    let size = dns
        .routing
        .flat
        .iter()
        .chain(&dns.node_host)
        .chain(
            dns.resolver
                .iter()
                .flat_map(|r| &r.0)
                .flat_map(|(_, s)| responses(s)),
        )
        .map(|t| t.rules.len() + usize::from(t.fallback.is_some()))
        .chain([
            dns.routing.effective_request().rules.len() + 1,
            dns.routing.response.rules.len() + 1,
        ])
        .max()
        .unwrap();
    json!({"available":true,"max_rules":MAX_RULES.max(size)})
}

#[derive(Debug, Serialize)]
struct DnsRule {
    rule_id: String,
    index: usize,
    expression: String,
    action: &'static str,
    upstream: Option<String>,
    source: Option<RuleSource>,
    kind: &'static str,
}

#[derive(Debug, Serialize)]
pub(super) struct DnsRuleList {
    generation_id: String,
    request: Vec<DnsRule>,
    response: Vec<DnsRule>,
    request_fallback_anchor: Option<Value>,
    response_fallback_anchor: Option<Value>,
    routing: Vec<PipelineRule>,
    node_host: Vec<PipelineRule>,
    resolvers: Vec<ResolverRules>,
}

#[derive(Debug, Serialize)]
struct ResolverRules {
    resolver: String,
    response: Vec<PipelineRule>,
}

#[derive(Debug, Serialize)]
struct PipelineRule {
    index: usize,
    kind: &'static str,
    expression: String,
    target: String,
    source: Option<RuleSource>,
}

fn location(
    state: &NativeState,
    index: Option<usize>,
    pick: impl FnOnce(&SourceIndex) -> Option<&RuleSourceList>,
) -> Option<(RuleSource, String)> {
    state
        .observation
        .configuration
        .located_rule(|sources| {
            let list = pick(sources)?;
            match index {
                Some(i) => list.rules.get(i),
                None => list.fallback.as_ref(),
            }
        })
        .map(super::super::routing::located)
}

fn pipeline_rules(
    table: &RuleTable,
    source: impl Fn(Option<usize>) -> Option<(RuleSource, String)>,
) -> Vec<PipelineRule> {
    let row =
        |index, conditions: &[honk_config::dns::pipeline::Condition], stages: &[StageExpr]| {
            // A programmatic config has the admitted AST but no source spelling.
            let target = serde_json::to_string(stages).expect("serializable DNS stages");
            let (loc, text) = source(index).unzip();
            PipelineRule {
                index: index.unwrap_or(table.rules.len()),
                kind: if index.is_some() { "rule" } else { "fallback" },
                expression: text.unwrap_or_else(|| {
                    if index.is_some() {
                        format!(
                            "{} -> {target}",
                            serde_json::to_string(conditions).expect("serializable DNS conditions")
                        )
                    } else {
                        format!("fallback: {target}")
                    }
                }),
                target,
                source: loc,
            }
        };
    table
        .rules
        .iter()
        .enumerate()
        .map(|(i, r)| row(Some(i), &r.conditions, &r.target))
        .chain(table.fallback.as_deref().map(|s| row(None, &[], s)))
        .collect()
}

/// A wire `action` and its `upstream`.
type Action = (&'static str, Option<String>);

pub(in crate::native_api) async fn serve(
    state: &NativeState,
    uri: &Uri,
    id: &RequestId,
) -> Result<Response, ApiError> {
    parse_query(uri, &[], id)?;
    let result = snapshot(state, Instant::now() + TIMEOUT, id).await?;
    Ok(Json(super::super::config::administrative_projection(
        state,
        json!(result),
    )?)
    .into_response())
}

pub(super) async fn snapshot(
    state: &NativeState,
    deadline: Instant,
    id: &RequestId,
) -> Result<DnsRuleList, ApiError> {
    tokio::time::timeout_at(deadline.into(), async {
        let _backend = state.backend.read().await;
        let current = state.published.load();
        let config = &current.config;
        let generation = current.generation;
        list(state, &config.dns, generation)
    })
    .await
    .map_err(|_| snapshot_unavailable(id))
}

fn list(state: &NativeState, dns: &DnsConfig, generation: u64) -> DnsRuleList {
    let routing = &dns.routing;
    let request = routing.effective_request();
    let response = &routing.response;
    DnsRuleList {
        generation_id: format!("{}:{generation}", state.instance_id),
        request_fallback_anchor: state
            .observation
            .configuration
            .fallback_anchor(|i| i.dns_request.fallback_anchor),
        response_fallback_anchor: state
            .observation
            .configuration
            .fallback_anchor(|i| i.dns_response.fallback_anchor),
        request: entries(
            state,
            generation,
            false,
            request
                .rules
                .iter()
                .map(|rule| (rule.conditions.as_slice(), request_action(&rule.action))),
            request_action(&request.fallback),
        ),
        response: entries(
            state,
            generation,
            true,
            response
                .rules
                .iter()
                .map(|rule| (rule.conditions.as_slice(), response_action(&rule.action))),
            response_action(&response.fallback),
        ),
        routing: routing.flat.as_ref().map_or_else(Vec::new, |t| {
            pipeline_rules(t, |i| location(state, i, |s| Some(&s.dns_routing)))
        }),
        node_host: dns.node_host.as_ref().map_or_else(Vec::new, |t| {
            pipeline_rules(t, |i| location(state, i, |s| Some(&s.dns_node_host)))
        }),
        resolvers: dns
            .resolver
            .iter()
            .flat_map(|r| &r.0)
            .map(|(name, stages)| ResolverRules {
                resolver: name.clone(),
                response: responses(stages)
                    .flat_map(|t| {
                        pipeline_rules(t, |i| {
                            location(state, i, |s| s.dns_resolver_responses.get(name))
                        })
                    })
                    .collect(),
            })
            .collect(),
    }
}

fn entries<'c>(
    state: &NativeState,
    generation: u64,
    response: bool,
    parsed: impl ExactSizeIterator<Item = (&'c [DnsCond], Action)>,
    fallback: Action,
) -> Vec<DnsRule> {
    let list = if response {
        "dns_response"
    } else {
        "dns_request"
    };
    let located = |index| {
        location(state, index, |s| {
            Some(if response {
                &s.dns_response
            } else {
                &s.dns_request
            })
        })
    };
    let count = parsed.len();
    let entry = |index: Option<usize>, (action, upstream): Action| {
        let (source, expression) = located(index).unzip();
        let instance = &state.instance_id;
        DnsRule {
            // Mirrors `/rules` ids with the list name in front of the ordinal.
            rule_id: match index {
                Some(index) => format!("{instance}:{generation}:{list}:rule:{index}"),
                None => format!("{instance}:{generation}:{list}:fallback"),
            },
            index: index.unwrap_or(count),
            expression: expression.unwrap_or_default(),
            action,
            upstream,
            source,
            kind: if index.is_some() { "rule" } else { "fallback" },
        }
    };
    let mut rules = Vec::with_capacity(count + 1);
    for (index, (conditions, action)) in parsed.enumerate() {
        let mut rule = entry(Some(index), action);
        if rule.expression.is_empty() {
            rule.expression = format!("{} -> {}", display(conditions), target(&rule));
        }
        rules.push(rule);
    }
    let mut fallback = entry(None, fallback);
    if fallback.expression.is_empty() {
        fallback.expression = format!("fallback: {}", target(&fallback));
    }
    rules.push(fallback);
    rules
}

fn request_action(action: &DnsRequestAction) -> Action {
    match action {
        DnsRequestAction::Upstream(name) => ("upstream", Some(name.clone())),
        DnsRequestAction::AsIs => ("asis", None),
        DnsRequestAction::Reject => ("reject", None),
    }
}

fn response_action(action: &DnsResponseAction) -> Action {
    match action {
        DnsResponseAction::Upstream(name) => ("requery", Some(name.clone())),
        DnsResponseAction::Accept => ("accept", None),
        DnsResponseAction::Reject => ("reject", None),
    }
}

/// The configuration spelling of an action: the upstream name, or the keyword.
fn target(rule: &DnsRule) -> &str {
    rule.upstream.as_deref().unwrap_or(rule.action)
}

/// A readable form of parsed conditions, used only when the accepted sources
/// cannot place the rule, so there is no source text to show.
fn display(conditions: &[DnsCond]) -> String {
    let render = |name: &str, not: bool, args: Vec<String>| {
        format!("{}{name}({})", if not { "!" } else { "" }, args.join(", "))
    };
    conditions
        .iter()
        .map(|condition| match condition {
            DnsCond::Qname { not, matchers } => render(
                "qname",
                *not,
                matchers
                    .iter()
                    .map(|matcher| match matcher {
                        DnsDomainMatcher::Full(value) => format!("full: {value}"),
                        DnsDomainMatcher::Suffix(value) => format!("suffix: {value}"),
                        DnsDomainMatcher::Keyword(value) => format!("keyword: {value}"),
                        DnsDomainMatcher::Regex(value) => format!("regex: {value}"),
                        DnsDomainMatcher::Geosite(value) => format!("geosite: {value}"),
                    })
                    .collect(),
            ),
            DnsCond::Qtype { not, types } => {
                render("qtype", *not, types.iter().map(u16::to_string).collect())
            }
            DnsCond::Sip { not, cidrs } => render("sip", *not, cidrs.clone()),
            DnsCond::Subtag { not, tags } => render(
                "subtag",
                *not,
                tags.iter()
                    .map(|tag| match tag {
                        DnsTagMatcher::Exact(value) => value.clone(),
                        DnsTagMatcher::Keyword(value) => format!("keyword: {value}"),
                        DnsTagMatcher::Regex(value) => format!("regex: {value}"),
                    })
                    .collect(),
            ),
            DnsCond::Upstream { not, names } => render("upstream", *not, names.clone()),
            DnsCond::Ip { not, cidrs, geoip } => render(
                "ip",
                *not,
                cidrs
                    .iter()
                    .cloned()
                    .chain(geoip.iter().map(|code| format!("geoip: {code}")))
                    .collect(),
            ),
        })
        .collect::<Vec<_>>()
        .join(" && ")
}
