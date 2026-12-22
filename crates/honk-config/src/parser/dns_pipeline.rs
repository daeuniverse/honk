mod expr;

use super::cursor::{BodySyntax, Segment};
use super::read::Text;
use super::{ParserDiagnostics, dns};
use crate::dns::{DnsCacheConfig, DnsConfig, pipeline::*};
use crate::error::DetailedConfigError;

#[derive(Clone, Copy)]
pub(super) enum Table<'a> {
    Request,
    Response,
    Routing,
    NodeHost,
    Resolver(&'a str),
    Inline,
}

impl Table<'_> {
    fn field(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Response => "response",
            Self::Routing => "routing",
            Self::NodeHost => "node_host",
            Self::Resolver(_) => "resolver",
            Self::Inline => "response",
        }
    }
}

pub(super) type Index<'s, 'd, 'a> =
    dyn FnMut(Table<'_>, Option<usize>, Text<'d, 'a>, &[Segment<'d, 'a>]) + 's;

pub(super) struct Reader<'s, 'sink, 'd, 'a> {
    pub diagnostics: &'s mut ParserDiagnostics<'sink>,
    pub sources: &'s mut Sources,
    pub index: &'s mut Index<'s, 'd, 'a>,
}

fn bad(t: Text<'_, '_>, message: &'static str) -> DetailedConfigError {
    dns::dns_error(t, "invalid-dns-pipeline", "pipeline", message)
}

fn continuation(t: Text<'_, '_>) -> bool {
    t.raw().starts_with("->") || t.raw().starts_with("|>")
}

pub(super) fn routing_shape(s: &Segment<'_, '_>) -> (bool, bool) {
    let mut legacy = false;
    let mut flat = false;
    for child in s.body_with(BodySyntax::DnsPipeline).into_iter().flatten() {
        if child.is_block() && matches!(child.header(), "request" | "response") {
            legacy = true;
        } else {
            let t = Text::segment(&child);
            flat |= (!child.is_block() && !child.is_ignored())
                || t.find("->").is_some()
                || t.find("|>").is_some()
                || t.raw().starts_with("fallback:");
        }
    }
    (legacy, flat)
}

impl<'d, 'a> Reader<'_, '_, 'd, 'a> {
    pub(super) fn record(&mut self, field: &'static str, ordinal: Option<usize>, t: Text<'d, 'a>) {
        self.sources.record(
            Place(field, ordinal),
            t.source,
            t.span,
            t.source.reference(),
        );
    }

    fn fold(
        &mut self,
        s: &Segment<'d, 'a>,
    ) -> Result<Vec<Vec<Segment<'d, 'a>>>, DetailedConfigError> {
        let mut groups: Vec<Vec<Segment<'d, 'a>>> = Vec::new();
        for child in s.body_with(BodySyntax::DnsPipeline).into_iter().flatten() {
            let t = Text::segment(&child).trim();
            dns::terminal_scalar_quote(t, self.diagnostics)?;
            if t.raw().ends_with("->") || t.raw().ends_with("|>") {
                return Err(bad(t, "place the connector at the start of the next line"));
            }
            if continuation(t) {
                if !t
                    .raw()
                    .as_bytes()
                    .get(2)
                    .is_some_and(u8::is_ascii_whitespace)
                {
                    return Err(bad(t, "separate DNS stage connectors with whitespace"));
                }
                let Some(group) = groups
                    .last_mut()
                    .filter(|g| child.continues(g.last().unwrap()))
                else {
                    return Err(bad(
                        t,
                        "orphan DNS continuation or blank line before connector",
                    ));
                };
                group.push(child);
            } else {
                groups.push(vec![child]);
            }
        }
        Ok(groups)
    }

    pub(super) fn resolvers(
        &mut self,
        section: &Segment<'d, 'a>,
        out: &mut Resolvers,
    ) -> Result<(), DetailedConfigError> {
        for group in self.fold(section)? {
            let first = &group[0];
            let t = Text::segment(first).trim();
            let (name, mut stages) =
                if first.body().is_some() && identifier(t.raw()) && group.len() == 1 {
                    let dup_name = out.0.iter().any(|(n, _)| n.eq_ignore_ascii_case(t.raw()));
                    let mut stages = Vec::new();
                    for row_group in self.fold(first)? {
                        let row = &row_group[0];
                        let text = Text::segment(row).trim();
                        if row_group.len() > 1 {
                            return Err(bad(
                                Text::segment(&row_group[1]),
                                "resolver fields cannot continue with a stage connector",
                            ));
                        }
                        if row.is_block() {
                            if text.raw() != "response" {
                                return Err(bad(text, "unknown resolver block"));
                            }
                            let ctx = if dup_name
                                || stages.iter().any(|s| matches!(s, StageExpr::Response(_)))
                            {
                                Table::Inline
                            } else {
                                Table::Resolver(t.raw())
                            };
                            let mut table = RuleTable::default();
                            self.table(row, &mut table, ctx, 0)?;
                            stages.push(StageExpr::Response(table));
                        } else {
                            let (key, value) = text
                                .kv()
                                .ok_or_else(|| bad(text, "expected a resolver key and value"))?;
                            if key.raw() == "upstream" {
                                if expr::parts(value, ">")?.len() != 1 {
                                    return Err(bad(value, "upstream accepts exactly one target"));
                                }
                                let before = stages.len();
                                expr::stage(value, &mut stages)?;
                                if !stages[before..].iter().any(|s| {
                                    matches!(
                                        s,
                                        StageExpr::Forward(_)
                                            | StageExpr::Fallback(_)
                                            | StageExpr::Parallel(_)
                                            | StageExpr::Asis
                                            | StageExpr::Hosts
                                    )
                                }) {
                                    return Err(bad(
                                        value,
                                        "upstream requires a resolver, upstream or combination",
                                    ));
                                }
                            } else if matches!(
                                key.raw(),
                                "drop_qtype"
                                    | "cache"
                                    | "project"
                                    | "prefer"
                                    | "ttl"
                                    | "timeout"
                                    | "ecs"
                                    | "reject"
                                    | "reply"
                            ) {
                                expr::field(key.raw(), value, &mut stages)?;
                            } else {
                                return Err(bad(key, "unknown resolver field"));
                            }
                        }
                    }
                    (t, stages)
                } else {
                    let (name, rhs) = t.kv().ok_or_else(|| {
                        bad(t, "expected a braced resolver declaration or name: target")
                    })?;
                    let ctx = if out
                        .0
                        .iter()
                        .any(|(n, _)| n.eq_ignore_ascii_case(name.raw()))
                    {
                        Table::Inline
                    } else {
                        Table::Resolver(name.raw())
                    };
                    (name, self.chain(&group, rhs, ctx, 0)?)
                };
            if !identifier(name.raw()) {
                return Err(bad(name, "expected one DNS resolver identifier"));
            }
            stages.sort_by_key(StageExpr::order);
            self.record("resolver", Some(out.0.len()), name);
            out.0.push((name.raw().to_ascii_lowercase(), stages));
        }
        Ok(())
    }

    fn chain(
        &mut self,
        group: &[Segment<'d, 'a>],
        first: Text<'d, 'a>,
        context: Table<'_>,
        depth: usize,
    ) -> Result<Vec<StageExpr>, DetailedConfigError> {
        let mut stages = Vec::new();
        for (i, segment) in group.iter().enumerate() {
            let t = if i == 0 {
                first.trim()
            } else {
                let header = Text::segment(segment).trim();
                header.sub(2, header.raw().len()).trim()
            };
            let parts = expr::parts(t, ">")?;
            for (k, part) in parts.iter().enumerate() {
                let part = part.trim();
                if segment.is_block() && k + 1 == parts.len() {
                    if part.raw() != "response" {
                        return Err(bad(part, "only response may own a block in a DNS chain"));
                    }
                    let ctx = if matches!(context, Table::Resolver(_))
                        && stages.iter().any(|s| matches!(s, StageExpr::Response(_)))
                    {
                        Table::Inline
                    } else {
                        context
                    };
                    let mut table = RuleTable::default();
                    self.table(segment, &mut table, ctx, depth + 1)?;
                    stages.push(StageExpr::Response(table));
                } else {
                    expr::stage(part, &mut stages)?;
                }
            }
        }
        stages.sort_by_key(StageExpr::order);
        Ok(stages)
    }

    pub(super) fn table(
        &mut self,
        section: &Segment<'d, 'a>,
        table: &mut RuleTable,
        context: Table<'_>,
        depth: usize,
    ) -> Result<(), DetailedConfigError> {
        if depth > 8 {
            return Err(bad(
                Text::segment(section),
                "DNS response table nesting exceeds eight",
            ));
        }
        for group in self.fold(section)? {
            let t = Text::segment(&group[0]).trim();
            let (index, segments, rhs, conditions) =
                if let Some((_, rhs)) = t.kv().filter(|(key, _)| key.raw() == "fallback") {
                    if table.fallback.is_some() {
                        return Err(bad(t, "duplicate DNS fallback declaration"));
                    }
                    (None, &group[..], rhs, Vec::new())
                } else {
                    let parts = expr::parts(t, ">")?;
                    let left = parts[0];
                    let offset = left.span.end - t.span.start;
                    let (segments, rhs) = if t.raw()[offset..].starts_with("->") {
                        (&group[..], t.sub(offset + 2, t.raw().len()).trim())
                    } else if !group[0].is_block()
                        && parts.len() == 1
                        && group.len() >= 2
                        && Text::segment(&group[1]).trim().raw().starts_with("->")
                    {
                        let header1 = Text::segment(&group[1]).trim();
                        (&group[1..], header1.sub(2, header1.raw().len()).trim())
                    } else {
                        return Err(bad(t, "separate the DNS condition and target with ->"));
                    };
                    (
                        Some(table.rules.len()),
                        segments,
                        rhs,
                        expr::conditions(left)?,
                    )
                };
            let target = self.chain(segments, rhs, Table::Inline, depth)?;
            (self.index)(context, index, t, &group);
            if let Some(i) = index {
                if matches!(context, Table::Routing | Table::NodeHost) {
                    self.record(context.field(), Some(i), t);
                }
                table.rules.push(Rule { conditions, target });
            } else {
                table.fallback = Some(target);
            }
        }
        Ok(())
    }

    pub(super) fn cache(
        &mut self,
        section: &Segment<'d, 'a>,
    ) -> Result<DnsCacheConfig, DetailedConfigError> {
        let mut cache = DnsCacheConfig::flat();
        let mut seen = std::collections::HashSet::new();
        let policy = cache.policy.as_mut().unwrap();
        for row in section
            .body_with(BodySyntax::DnsPipeline)
            .into_iter()
            .flatten()
        {
            let t = Text::segment(&row).trim();
            dns::terminal_scalar_quote(t, self.diagnostics)?;
            let (key, value) = t
                .kv()
                .filter(|_| !row.is_block())
                .ok_or_else(|| bad(t, "expected flat DNS cache fields, not named slots"))?;
            if !seen.insert(key.raw()) {
                return Err(bad(key, "duplicate DNS cache field"));
            }
            let v = value.unquote().raw();
            let invalid = || bad(value, "invalid value for DNS cache field");
            match key.raw() {
                "size" => cache.max_size = v.parse().map_err(|_| invalid())?,
                "ttl" => cache.ttl = v.parse().map_err(|_| invalid())?,
                "neg_ttl" => policy.neg_ttl = v.parse().map_err(|_| invalid())?,
                "stale_ttl" => cache.stale_reply_ttl = v.parse().map_err(|_| invalid())?,
                "stale_retention" => policy.stale_retention = v.parse().map_err(|_| invalid())?,
                "persist" => policy.persist = v.parse().map_err(|_| invalid())?,
                _ => return Err(bad(key, "unknown DNS cache field")),
            }
        }
        Ok(cache)
    }
}

#[cfg(feature = "conformance")]
pub(super) fn projection(
    section: &Segment<'_, '_>,
    diagnostics: &mut ParserDiagnostics<'_>,
) -> Option<serde_json::Value> {
    let mut sources = Sources::default();
    let mut reader = Reader {
        sources: &mut sources,
        diagnostics,
        index: &mut |_, _, _, _| {},
    };
    match section.header() {
        "cache" => Some(serde_json::json!(reader.cache(section).ok()?)),
        "resolver" => {
            let mut resolvers = Resolvers::default();
            reader.resolvers(section, &mut resolvers).ok()?;
            Some(serde_json::json!(resolvers))
        }
        name if name == "node_host" || (name == "routing" && routing_shape(section).1) => {
            let mut table = RuleTable::default();
            reader
                .table(
                    section,
                    &mut table,
                    if name == "node_host" {
                        Table::NodeHost
                    } else {
                        Table::Routing
                    },
                    0,
                )
                .ok()?;
            Some(serde_json::json!(table))
        }
        _ => None,
    }
}
