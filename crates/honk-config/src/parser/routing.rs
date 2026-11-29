use super::cursor::Segment;
use super::lexer::Span;
use super::read::Text;
use super::{ParserDiagnostics, normalize_geosite_code, read};
use crate::diagnostic::{SettingPath, Severity};
use crate::error::{DetailedConfigError, ErrorCategory};
use crate::routing::{RoutingCondition, RoutingConfig, RoutingRule};

/// A window over physical source pieces, including gaps owned by comments.
#[derive(Clone, Copy)]
pub(super) struct Expression<'p, 'd, 'a> {
    pieces: &'p [Text<'d, 'a>],
    pub(super) span: Span,
}

impl<'p, 'd, 'a> Expression<'p, 'd, 'a> {
    pub(super) fn new(pieces: &'p [Text<'d, 'a>]) -> Self {
        Self {
            pieces,
            span: Span {
                end: pieces.last().unwrap().span.end,
                ..pieces[0].span
            },
        }
    }

    pub(super) fn sub(self, start: usize, end: usize) -> Self {
        let first = self.pieces.partition_point(|piece| piece.span.end <= start);
        let last = if start == end {
            first
        } else {
            self.pieces.partition_point(|piece| piece.span.start < end)
        };
        Self {
            pieces: &self.pieces[first..last],
            span: Span {
                start,
                end,
                ..self.span
            },
        }
    }

    fn parts(self) -> impl DoubleEndedIterator<Item = Text<'d, 'a>> + 'p {
        self.pieces.iter().filter_map(move |piece| {
            let start = piece.span.start.max(self.span.start);
            let end = piece.span.end.min(self.span.end);
            (start < end).then(|| piece.sub(start - piece.span.start, end - piece.span.start))
        })
    }

    pub(super) fn trim(self) -> Self {
        let mut parts = self
            .parts()
            .map(Text::trim)
            .filter(|part| !part.raw().is_empty());
        if let Some(first) = parts.next() {
            let end = parts.next_back().unwrap_or(first).span.end;
            self.sub(first.span.start, end)
        } else {
            self.sub(self.span.start, self.span.start)
        }
    }

    pub(super) fn is_empty(self) -> bool {
        self.span.start == self.span.end
    }

    pub(super) fn starts_with(self, prefix: &str) -> bool {
        self.parts()
            .next()
            .is_some_and(|part| part.raw().starts_with(prefix))
    }

    pub(super) fn find(self, delimiter: &str) -> Option<usize> {
        self.parts()
            .find_map(|part| part.find(delimiter).map(|offset| part.span.start + offset))
    }

    pub(super) fn split<'s>(self, delimiter: &'s str) -> impl Iterator<Item = Self> + 's
    where
        'p: 's,
        'd: 's,
    {
        let mut delimiters = self
            .parts()
            .flat_map(move |part| part.delimiter_positions(delimiter));
        let mut start = self.span.start;
        let mut done = false;
        std::iter::from_fn(move || {
            if done {
                return None;
            }
            if let Some(end) = delimiters.next() {
                let part = self.sub(start, end).trim();
                start = end + delimiter.len();
                Some(part)
            } else {
                done = true;
                Some(self.sub(start, self.span.end).trim())
            }
        })
    }

    pub(super) fn parentheses(self) -> impl Iterator<Item = (usize, u8)> + 'p
    where
        'd: 'p,
    {
        self.parts().flat_map(Text::parentheses)
    }

    pub(super) fn display(self) -> String {
        let mut output = String::new();
        for part in self
            .parts()
            .map(Text::trim)
            .filter(|part| !part.raw().is_empty())
        {
            let raw = part.raw();
            // Preserve the existing complex-rule display across continuation lines.
            if !output.is_empty() && !raw.starts_with([')', ',']) {
                output.push(' ');
            }
            output.push_str(raw);
        }
        output
    }

    pub(super) fn unquote(self) -> Self {
        let text = self.trim();
        let mut parts = text.parts();
        match (parts.next(), parts.next()) {
            (Some(part), None) => {
                let part = part.unquote();
                text.sub(part.span.start, part.span.end)
            }
            _ => text,
        }
    }

    pub(super) fn value(self) -> std::borrow::Cow<'d, str> {
        let mut parts = self.parts();
        match (parts.next(), parts.next()) {
            (Some(part), None) => std::borrow::Cow::Borrowed(part.raw()),
            _ => std::borrow::Cow::Owned(self.display()),
        }
    }

    fn warn_glued_hash(self, diagnostics: &mut ParserDiagnostics<'_>) {
        for part in self.parts() {
            part.warn_glued_hash(diagnostics);
        }
    }

    fn error(self, code: &'static str, message: &'static str, index: usize) -> DetailedConfigError {
        let mut diagnostic =
            self.pieces[0]
                .source
                .diagnostic(self.span, Severity::Error, code, message);
        diagnostic.setting = SettingPath::new("routing").field("rules").index(index);
        diagnostic.entry_index = Some(index);
        diagnostic.terminal = true;
        DetailedConfigError {
            category: ErrorCategory::Parse,
            diagnostic: Box::new(diagnostic),
        }
    }
}

pub(super) enum IndexedRoute<'p, 'd, 'a, 'o> {
    Rule {
        ordinal: usize,
        statement: Expression<'p, 'd, 'a>,
        condition: Expression<'p, 'd, 'a>,
        target: Expression<'p, 'd, 'a>,
        outbound: &'o str,
        must: bool,
    },
    Fallback {
        statement: Expression<'p, 'd, 'a>,
        target: Expression<'p, 'd, 'a>,
        outbound: &'o str,
        must: bool,
    },
}

struct ParsedRoutingRule<'p, 'd, 'a> {
    rule: RoutingRule,
    complex_source: Option<String>,
    condition: Expression<'p, 'd, 'a>,
    target: Expression<'p, 'd, 'a>,
}

pub(super) fn parse_section(
    section: &[Segment<'_, '_>],
    diagnostics: &mut ParserDiagnostics<'_>,
) -> Result<RoutingConfig, super::ParseFailure> {
    parse_section_indexed(section, diagnostics, |_| {})
}

pub(super) fn parse_section_indexed(
    section: &[Segment<'_, '_>],
    diagnostics: &mut ParserDiagnostics<'_>,
    mut location: impl FnMut(IndexedRoute<'_, '_, '_, '_>),
) -> Result<RoutingConfig, super::ParseFailure> {
    let mut config = RoutingConfig::default();
    let lines = read::statements(section, diagnostics, super::cursor::BodySyntax::Expressions);
    let mut start = 0;
    let mut depth = 0usize;
    let mut ordinal = 0;
    for end in 0..lines.len() {
        if start < end && lines[start].span.source != lines[end].span.source {
            return Err(crate::ConfigError::Parse(
                "routing: unterminated parenthesized rule at source boundary".into(),
            )
            .into());
        }
        for (_, byte) in Expression::new(&lines[end..=end]).parentheses() {
            if byte == b'(' {
                depth += 1;
            } else {
                depth = depth.checked_sub(1).ok_or_else(|| {
                    crate::ConfigError::Parse("routing: unmatched closing parenthesis".into())
                })?;
            }
        }
        if depth != 0 {
            continue;
        }
        ordinal += 1;
        let statement = Expression::new(&lines[start..=end]).trim();
        // The lexer keeps U+000B as a word but `trim` drops it, so the statement can be empty.
        let anchor = statement.parts().next().unwrap_or(lines[start]);
        start = end + 1;
        diagnostics.entry_text(anchor, ordinal);
        if let Some(prefix) = ["fallback:", "default:"]
            .into_iter()
            .find(|prefix| statement.starts_with(prefix))
        {
            let value = statement
                .sub(statement.span.start + prefix.len(), statement.span.end)
                .trim();
            value.warn_glued_hash(diagnostics);
            let (outbound, must, mark) = parse_outbound(value, ordinal).map_err(|mut error| {
                error.diagnostic.setting = SettingPath::new("routing").field("fallback");
                error
            })?;
            location(IndexedRoute::Fallback {
                statement,
                target: value,
                outbound: &outbound,
                must,
            });
            // A later merged fallback replaces the whole action, including must/mark.
            config.default_outbound = outbound;
            config.default_must = must;
            config.default_mark = mark;
        } else {
            match parse_routing_rule(statement, config.rules.len(), ordinal, diagnostics) {
                Ok(Some(parsed)) => {
                    if let Some(source) = parsed.complex_source {
                        config.record_complex_rule_source(parsed.rule.name.clone(), source);
                    }
                    location(IndexedRoute::Rule {
                        ordinal: config.rules.len(),
                        statement,
                        condition: parsed.condition,
                        target: parsed.target,
                        outbound: parsed.rule.outbound.as_str(),
                        must: parsed.rule.must,
                    });
                    config.rules.push(parsed.rule);
                }
                Ok(None) => anchor.notice(
                    diagnostics,
                    Severity::Warning,
                    "unknown-statement",
                    "traffic statement without an arrow ignored",
                ),
                Err(error) => return Err(error.into()),
            }
        }
    }
    if depth != 0 {
        return Err(
            crate::ConfigError::Parse("routing: unterminated parenthesized rule".into()).into(),
        );
    }
    Ok(config)
}

fn parse_routing_rule<'p, 'd, 'a>(
    statement: Expression<'p, 'd, 'a>,
    index: usize,
    ordinal: usize,
    diagnostics: &mut ParserDiagnostics<'_>,
) -> Result<Option<ParsedRoutingRule<'p, 'd, 'a>>, DetailedConfigError> {
    let Some(arrow) = statement.find("->") else {
        return Ok(None);
    };
    let left = statement.sub(statement.span.start, arrow).trim();
    let right = statement.sub(arrow + 2, statement.span.end).trim();
    left.warn_glued_hash(diagnostics);
    right.warn_glued_hash(diagnostics);
    if let Some(offset) = right.find("->") {
        right
            .sub(offset, offset + 2)
            .parts()
            .next()
            .unwrap()
            .notice(
                diagnostics,
                Severity::Warning,
                "legacy-arrow-target",
                "additional arrows remain literal outbound data",
            );
    }
    let (outbound, must, mark) = parse_outbound(right, ordinal)?;
    let condition = parse_condition(left, ordinal)?;
    let complex =
        must || mark.is_some() || left.find("&&").is_some() || condition.needs_complex_display();
    let rule = RoutingRule {
        name: format!("rule-{index}"),
        condition,
        outbound: crate::routing::RoutingOutbound::Simple(outbound),
        priority: index as u32,
        must,
        mark,
    };
    Ok(Some(ParsedRoutingRule {
        rule,
        complex_source: complex.then(|| statement.display()),
        condition: left,
        target: right,
    }))
}

pub(super) fn parse_condition(
    expression: Expression<'_, '_, '_>,
    ordinal: usize,
) -> Result<RoutingCondition, DetailedConfigError> {
    parse_condition_inner(expression, ordinal, false)
}

pub(super) fn parse_condition_strict(
    expression: Expression<'_, '_, '_>,
    ordinal: usize,
) -> Result<RoutingCondition, DetailedConfigError> {
    parse_condition_inner(expression, ordinal, true).map_err(|mut error| {
        error.diagnostic.setting = SettingPath::new("datapath");
        error
    })
}

fn parse_condition_inner(
    expression: Expression<'_, '_, '_>,
    ordinal: usize,
    strict: bool,
) -> Result<RoutingCondition, DetailedConfigError> {
    let mut condition = RoutingCondition::default();
    for matcher in expression.split("&&").filter(|matcher| !matcher.is_empty()) {
        parse_route_matcher(&mut condition, matcher, ordinal, strict)?;
    }
    Ok(condition)
}

fn parse_outbound(
    target: Expression<'_, '_, '_>,
    ordinal: usize,
) -> Result<(String, bool, Option<u32>), DetailedConfigError> {
    let invalid_options = || {
        target.error(
            "invalid-direct-options",
            "direct accepts only one mark and one must option",
            ordinal,
        )
    };
    if target.find("->").is_none()
        && let Some(open) = target.find("(")
        && target.sub(target.span.start, open).trim().value() == "direct"
    {
        let mut parentheses = target.parentheses();
        parentheses.next();
        let Some((close, b')')) = parentheses.next() else {
            return Err(invalid_options());
        };
        if parentheses.next().is_some() || !target.sub(close + 1, target.span.end).trim().is_empty()
        {
            return Err(invalid_options());
        }
        let options = target.sub(open + 1, close).trim();
        let mut must = false;
        let mut mark = None;
        if !options.is_empty() {
            for option in options.split(",") {
                if option.unquote().value() == "must" && !must {
                    must = true;
                    continue;
                }
                let Some(colon) = option.find(":") else {
                    return Err(invalid_options());
                };
                if option.sub(option.span.start, colon).trim().value() != "mark" || mark.is_some() {
                    return Err(invalid_options());
                }
                let value = option.sub(colon + 1, option.span.end).unquote().value();
                let (digits, radix) = value
                    .strip_prefix("0x")
                    .or_else(|| value.strip_prefix("0X"))
                    .map_or((value.as_ref(), 10), |digits| (digits, 16));
                mark = Some(
                    u32::from_str_radix(digits, radix)
                        .ok()
                        .filter(|_| !digits.starts_with('+'))
                        .ok_or_else(|| {
                            option.error(
                                "invalid-routing-mark",
                                "mark must be a decimal or 0x hexadecimal u32",
                                ordinal,
                            )
                        })?,
                );
            }
        }
        return Ok(("direct".into(), must, mark));
    }
    let mut outbound = target.display();
    let must = outbound.ends_with("(must)");
    if must {
        outbound.truncate(outbound.len() - "(must)".len());
        outbound.truncate(outbound.trim_end().len());
    }
    Ok((outbound, must, None))
}

fn parse_route_matcher(
    condition: &mut RoutingCondition,
    matcher: Expression<'_, '_, '_>,
    ordinal: usize,
    strict: bool,
) -> Result<(), DetailedConfigError> {
    let negated = matcher.starts_with("!");
    let matcher = if negated {
        matcher.sub(matcher.span.start + 1, matcher.span.end).trim()
    } else {
        matcher
    };
    if matcher.is_empty() {
        return Ok(());
    }
    let mut target = if negated {
        condition.not.fields_mut()
    } else {
        condition.fields_mut()
    };
    for name in [
        "pname",
        "dip",
        "sip",
        "domain",
        "dport",
        "sport",
        "l4proto",
        "ipversion",
        "mac",
        "dscp",
    ] {
        if let Some(args) = parse_call(matcher, name, ordinal, strict)? {
            match name {
                "dip" => parse_ip_args(&args, &mut target),
                "domain" => parse_domain_args(&args, &mut target),
                _ => {
                    let field = match name {
                        "pname" => target.process_name,
                        "sip" => target.source_ip,
                        "dport" => target.port,
                        "sport" => target.source_port,
                        "l4proto" => target.protocol,
                        "ipversion" => target.ip_version,
                        "mac" => target.mac,
                        "dscp" => target.dscp,
                        _ => unreachable!(),
                    };
                    field.extend(
                        args.into_iter()
                            .map(|argument| argument.value().into_owned()),
                    );
                }
            }
            return Ok(());
        }
    }
    for prefix in [
        "geosite:", "geoip:", "domain:", "suffix:", "keyword:", "full:", "regex:",
    ] {
        if matcher.starts_with(prefix) {
            let value = matcher
                .sub(matcher.span.start + prefix.len(), matcher.span.end)
                .unquote()
                .value();
            match prefix {
                "geosite:" => target.geosite.push(normalize_geosite_code(&value)),
                "geoip:" => target.geo_ip.push(normalize_geosite_code(&value)),
                "domain:" | "suffix:" => target.domain_suffix.push(value.into_owned()),
                "keyword:" => target.domain_keyword.push(value.into_owned()),
                "full:" => target.domain.push(value.into_owned()),
                "regex:" => target.domain_regex.push(value.into_owned()),
                _ => unreachable!(),
            }
            return Ok(());
        }
    }
    Err(matcher.error(
        "unknown-traffic-predicate",
        "unknown traffic predicate",
        ordinal,
    ))
}

fn parse_call<'p, 'd, 'a>(
    matcher: Expression<'p, 'd, 'a>,
    name: &str,
    ordinal: usize,
    strict: bool,
) -> Result<Option<Vec<Expression<'p, 'd, 'a>>>, DetailedConfigError> {
    if !matcher.parts().next().is_some_and(|part| {
        part.raw()
            .strip_prefix(name)
            .is_some_and(|rest| rest.starts_with('('))
    }) {
        return Ok(None);
    }
    let call = matcher.sub(matcher.span.start + name.len(), matcher.span.end);
    let Some((position, _)) = call.parentheses().find(|(_, byte)| *byte == b')') else {
        return Ok(None);
    };
    let trailing = call.sub(position + 1, call.span.end);
    if !trailing.trim().is_empty() {
        if trailing.span.start == trailing.trim().span.start {
            return Err(trailing.trim().error(
                "trailing-matcher-text",
                "matcher call has trailing text",
                ordinal,
            ));
        }
        return Ok(None);
    }
    let mut args = Vec::new();
    for argument in call
        .sub(call.span.start + 1, position)
        .split(",")
        .map(Expression::unquote)
    {
        if argument.is_empty() {
            if strict {
                return Err(matcher.error(
                    "empty-matcher-argument",
                    "firewall and NAT matchers require non-empty arguments and list elements",
                    ordinal,
                ));
            }
        } else {
            args.push(argument);
        }
    }
    Ok(Some(args))
}

fn parse_domain_args(
    args: &[Expression<'_, '_, '_>],
    cond: &mut crate::routing::ConditionFields<'_>,
) {
    for a in args {
        let prefix = ["geosite:", "keyword:", "full:", "regex:", "suffix:"]
            .into_iter()
            .find(|prefix| a.starts_with(prefix));
        if let Some(prefix) = prefix {
            let value = a
                .sub(a.span.start + prefix.len(), a.span.end)
                .unquote()
                .value();
            match prefix {
                "geosite:" => cond.geosite.push(normalize_geosite_code(&value)),
                "keyword:" => cond.domain_keyword.push(value.into_owned()),
                "full:" => cond.domain.push(value.into_owned()),
                "regex:" => cond.domain_regex.push(value.into_owned()),
                "suffix:" => cond.domain_suffix.push(value.into_owned()),
                _ => unreachable!(),
            }
        } else {
            cond.domain_suffix.push(a.value().into_owned());
        }
    }
}

fn parse_ip_args(args: &[Expression<'_, '_, '_>], cond: &mut crate::routing::ConditionFields<'_>) {
    for a in args {
        if a.starts_with("geoip:") {
            let value = a
                .sub(a.span.start + "geoip:".len(), a.span.end)
                .unquote()
                .value();
            cond.geo_ip.push(normalize_geosite_code(&value));
        } else {
            cond.ip.push(a.value().into_owned());
        }
    }
}
