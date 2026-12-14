//! Inspection and bounded source-time capture of the accepted compiled routing policy.

use super::{
    CompiledCondition, CompiledPredicate, ConnectionInfo, DomainRouting, RouteMatch, Router,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MatchResult {
    Matched,
    NotMatched,
    Indeterminate,
    Skipped,
}

impl From<Option<bool>> for MatchResult {
    fn from(value: Option<bool>) -> Self {
        match value {
            Some(true) => Self::Matched,
            Some(false) => Self::NotMatched,
            None => Self::Indeterminate,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EvaluatedRule {
    pub(crate) result: MatchResult,
    pub(crate) conditions: Vec<MatchResult>,
}

impl honk_matcher::eval::TraceSink<CompiledCondition> for [EvaluatedRule] {
    fn condition(&mut self, rule: usize, index: usize, value: Option<bool>) {
        if let Some(slot) = self.get_mut(rule).and_then(|r| r.conditions.get_mut(index)) {
            *slot = value.into();
        }
    }

    fn rule_result(&mut self, rule: usize, value: Option<bool>) {
        if let Some(row) = self.get_mut(rule) {
            row.result = value.into();
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ObservedRoute<'a> {
    pub(crate) matched: Option<RouteMatch<'a>>,
    pub(crate) rules: Vec<EvaluatedRule>,
    pub(crate) truncated: bool,
}

impl Router {
    pub(crate) fn route_full_observed(
        &self,
        conn: &ConnectionInfo,
        bitmap: Option<&DomainRouting>,
        max_steps: usize,
    ) -> ObservedRoute<'_> {
        let (mut rules, truncated) = self.trace_slots(max_steps);
        let matched = self.route_with_sink(conn, bitmap, rules.as_mut_slice());
        ObservedRoute {
            matched,
            rules,
            truncated,
        }
    }

    // Budgets bound evidence slots, not the routing decision.
    pub(crate) fn trace_slots(&self, max_steps: usize) -> (Vec<EvaluatedRule>, bool) {
        let mut remaining = max_steps;
        let mut rules = Vec::with_capacity(max_steps.min(self.routes.len().saturating_add(1)));
        let mut truncated = false;
        for route in self.routes.iter() {
            if remaining == 0 {
                truncated = true;
                break;
            }
            remaining -= 1;
            let count = route.conditions.len().min(remaining);
            rules.push(EvaluatedRule {
                result: MatchResult::Skipped,
                conditions: vec![MatchResult::Skipped; count],
            });
            remaining -= count;
            if count < route.conditions.len() {
                truncated = true;
                break;
            }
        }
        if !truncated {
            if remaining == 0 {
                truncated = true;
            } else {
                rules.push(EvaluatedRule {
                    result: MatchResult::Skipped,
                    conditions: Vec::new(),
                });
            }
        }

        (rules, truncated)
    }
}

#[derive(Debug, Clone)]
pub(super) struct SourceCondition {
    not: bool,
    kind: &'static str,
    values: Box<[(&'static str, Box<str>)]>,
}

impl SourceCondition {
    pub(super) fn new(
        compiled: &CompiledCondition,
        configured: &honk_config::routing::RoutingCondition,
    ) -> Self {
        macro_rules! field {
            ($name:ident) => {
                if compiled.not {
                    configured.not.$name.as_slice()
                } else {
                    configured.$name.as_slice()
                }
            };
        }
        let (kind, fields): (&str, &[(&str, &[String])]) = match &compiled.predicate {
            CompiledPredicate::Domain(_) => (
                "domain",
                &[
                    ("full: ", field!(domain)),
                    ("suffix: ", field!(domain_suffix)),
                    ("keyword: ", field!(domain_keyword)),
                    ("regex: ", field!(domain_regex)),
                    ("geosite: ", field!(geosite)),
                ],
            ),
            CompiledPredicate::DestinationIp(_) => {
                ("dip", &[("", field!(ip)), ("geoip: ", field!(geo_ip))])
            }
            CompiledPredicate::SourceIp(_) => ("sip", &[("", field!(source_ip))]),
            CompiledPredicate::DestinationPort(_) => ("dport", &[("", field!(port))]),
            CompiledPredicate::SourcePort(_) => ("sport", &[("", field!(source_port))]),
            CompiledPredicate::Protocol(_) => ("l4proto", &[("", field!(protocol))]),
            CompiledPredicate::IpVersion(_) => ("ipversion", &[("", field!(ip_version))]),
            CompiledPredicate::Dscp(_) => ("dscp", &[("", field!(dscp))]),
            CompiledPredicate::ProcessName(_) => ("pname", &[("", field!(process_name))]),
            CompiledPredicate::Mac(_) => ("mac", &[("", field!(mac))]),
        };
        Self {
            not: compiled.not,
            kind,
            values: fields
                .iter()
                .flat_map(|(prefix, values)| {
                    values.iter().map(move |v| (*prefix, v.as_str().into()))
                })
                .collect(),
        }
    }

    fn parts(&self) -> impl Iterator<Item = &str> + Clone {
        [if self.not { "!" } else { "" }, self.kind, "("]
            .into_iter()
            .chain(
                self.values.iter().enumerate().flat_map(|(i, (prefix, v))| {
                    [if i == 0 { "" } else { ", " }, *prefix, v.as_ref()]
                }),
            )
            .chain([")"])
    }
}

impl super::CompiledRoute {
    pub(crate) fn condition_expression<const BOUNDED: bool>(&self, i: usize) -> String {
        render::<BOUNDED>(self.source[i].parts())
    }

    pub(crate) fn expression(&self) -> String {
        if self.source.is_empty() {
            return "empty rule (never matches)".into();
        }
        render::<true>(
            self.source.iter().enumerate().flat_map(|(i, c)| {
                std::iter::once(if i == 0 { "" } else { " && " }).chain(c.parts())
            }),
        )
    }
}

pub(crate) fn missing_input(predicate: &CompiledPredicate) -> &'static str {
    match predicate {
        CompiledPredicate::Domain(_) => "domain",
        CompiledPredicate::DestinationIp(_) | CompiledPredicate::IpVersion(_) => "dst_ip",
        CompiledPredicate::SourceIp(_) => "src_ip",
        CompiledPredicate::DestinationPort(_) => "dst_port",
        CompiledPredicate::SourcePort(_) => "src_port",
        CompiledPredicate::Protocol(_) => "network",
        CompiledPredicate::Dscp(_) => "dscp",
        CompiledPredicate::ProcessName(_) => "pname",
        CompiledPredicate::Mac(_) => "src_mac",
    }
}

fn render<'a, const BOUNDED: bool>(parts: impl Iterator<Item = &'a str> + Clone) -> String {
    // Dictionaries charge capacity, so size the frozen string without formatting it twice.
    let size = parts.clone().try_fold(0, |len, s| {
        if BOUNDED && s.len() > 512 - len {
            Err(len + s.ceil_char_boundary(512 - len) + '…'.len_utf8())
        } else {
            Ok(len + s.len())
        }
    });
    let mut text = String::with_capacity(size.unwrap_or_else(|len| len));
    for part in parts {
        if BOUNDED && part.len() > 512 - text.len() {
            text.push_str(&part[..part.ceil_char_boundary(512 - text.len())]);
            text.push('…');
            break;
        }
        text.push_str(part);
    }
    text
}
