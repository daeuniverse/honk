use super::{
    SourceEditError, Splices, append_entry, insert_before_close, is_bare_key, line_ending,
    line_indent, line_of, managed_document, managed_entry, plain_document, quote_dae_scalar,
    quote_scalar, remove_declaration,
};
use crate::{
    assets::AssetsConfig,
    parser::{
        cursor::{BodySyntax, Document, Segment},
        diagnostics::ParserDiagnostics,
        entries,
        read::Text,
        sources::SourceSnapshot,
    },
    subscription::Subscription,
};
use std::ops::Range;

/// Per-subscription settings for a new entry; `None` keeps the default.
#[derive(Debug, Default, Clone, Copy)]
pub struct SubscriptionOptions<'a> {
    pub update_interval: Option<u64>,
    pub user_agent: Option<&'a str>,
    pub cache: Option<bool>,
    pub route: Option<&'a str>,
}

/// Append an unfetched HTTP(S) subscription, rejecting duplicate source names.
/// Fetching and whole-candidate admission remain the coordinator's responsibility.
pub fn append_subscription_source(
    source: &SourceSnapshot,
    name: &str,
    url: &str,
    options: &SubscriptionOptions<'_>,
) -> Result<String, SourceEditError> {
    if url::Url::parse(url)
        .ok()
        .is_none_or(|parsed| parsed.host_str().is_none())
    {
        return Err(SourceEditError::default());
    }
    let quote = |value: &str| quote_scalar(value, None);
    let mut fields = Vec::new();
    if let Some(user_agent) = options.user_agent {
        fields.push(format!("ua: {}", quote(user_agent)?));
    }
    if let Some(seconds) = options.update_interval {
        fields.push(format!("interval: {seconds}s"));
    }
    if let Some(cache) = options.cache {
        fields.push(format!("cache: {cache}"));
    }
    if let Some(route) = options.route {
        fields.push(format!("route: {}", quote_dae_scalar(route)?));
    }
    let (entry, config) = managed_entry("subscription", name, &quote(url)?, &fields)?;
    let [subscription] = config.subscriptions.as_slice() else {
        return Err(SourceEditError::default());
    };
    let defaults = Subscription::default();
    if subscription.name != name
        || subscription.url != url
        || subscription.user_agent.as_deref() != options.user_agent
        || subscription.update_interval
            != options.update_interval.unwrap_or(defaults.update_interval)
        || subscription.cache != options.cache.unwrap_or(defaults.cache)
        || subscription.download_detour != options.route.unwrap_or_default()
    {
        return Err(SourceEditError::default());
    }
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err(SourceEditError::with_reason(Some(
            "subscription URL must use http:// or https://",
        )));
    }
    let document = managed_document(source)?;
    let sections = document
        .sections()
        .filter(|root| root.header() == "subscription")
        .collect::<Vec<_>>();
    let mut notices = Vec::new();
    let mut diagnostics = ParserDiagnostics::new(&mut notices, source.source.clone());
    // Only names are compared, and they do not depend on `assets` defaults.
    let subscriptions =
        entries::parse_subscription_section(&sections, &AssetsConfig::default(), &mut diagnostics)
            .map_err(|_| SourceEditError::default())?;
    if subscriptions.iter().any(|existing| existing.name == name) {
        return Err(SourceEditError::default());
    }
    Ok(append_entry(&document, "subscription", &entry))
}

/// Match by name and fetch identity (URL, configured UA, headers), never the
/// parser's random subscription UUID or mutable refresh metadata. Ambiguous
/// duplicate declarations and legacy headers owning child entries are rejected.
/// `assets` is the loaded configuration's block, which any source may declare,
/// so an entry's effective UA matches the live subscription's.
pub fn remove_subscription_source(
    source: &SourceSnapshot,
    subscription: &Subscription,
    assets: &AssetsConfig,
) -> Result<Option<String>, SourceEditError> {
    let document = managed_document(source)?;
    let range = subscription_range(&document, assets, |row| {
        subscription_matches(row, subscription)
    })?;
    Ok(range.map(|range| remove_declaration(&source.content, range)))
}

fn subscription_matches(row: &Subscription, target: &Subscription) -> bool {
    row.name == target.name
        && row.url == target.url
        && row.headers == target.headers
        && row.user_agent.as_deref().unwrap_or_default()
            == target.user_agent.as_deref().unwrap_or_default()
}

fn subscription_range(
    document: &Document<'_>,
    assets: &AssetsConfig,
    matches: impl Fn(&Subscription) -> bool,
) -> Result<Option<Range<usize>>, SourceEditError> {
    let sections = document
        .sections()
        .filter(|root| root.header() == "subscription")
        .collect::<Vec<_>>();
    let mut notices = Vec::new();
    let mut diagnostics = ParserDiagnostics::new(&mut notices, document.source().reference());
    let mut target = None;
    let mut ambiguous = false;
    entries::parse_subscription_section_indexed(
        &sections,
        assets,
        &mut diagnostics,
        |existing, spans| {
            if matches(&existing) {
                if spans.removable {
                    let span = spans.declaration;
                    ambiguous |= target.replace(span.start..span.end).is_some();
                } else {
                    ambiguous = true;
                }
            }
        },
    )
    .map_err(|_| SourceEditError::default())?;
    if ambiguous {
        return Err(SourceEditError::default());
    }
    Ok(target)
}

#[derive(Default)]
pub struct SubscriptionEdit<'a> {
    pub name: Option<&'a str>,
    pub user_agent: Option<Option<&'a str>>,
    pub update_interval: Option<u64>,
    pub cache: Option<bool>,
    pub route: Option<Option<&'a str>>,
}

fn entry_at<'d, 'a>(segment: Segment<'d, 'a>, start: usize) -> Option<Segment<'d, 'a>> {
    if segment.span().start == start {
        return Some(segment);
    }
    let child = segment
        .body_with(BodySyntax::Entries)?
        .find(|child| (child.span().start..child.span().end).contains(&start))?;
    entry_at(child, start)
}

pub(super) fn option_spans<'d, 'a>(
    entry: &Segment<'d, 'a>,
    keys: &[&str],
    legacy: bool,
    fields: &mut Vec<(Text<'d, 'a>, Text<'d, 'a>)>,
) {
    for child in entry.body().into_iter().flatten() {
        let text = Text::segment(&child);
        if child.is_block() {
            if !legacy
                && text.kv().is_some_and(|(_, value)| {
                    value
                        .quoted_prefix()
                        .is_some_and(|quoted| quoted.span == value.span)
                })
            {
                continue;
            }
            option_spans(&child, keys, legacy, fields);
        } else if !child.is_ignored()
            && let Some((field, value)) = text.kv()
            && keys.contains(&field.raw())
        {
            fields.push((text, value));
        }
    }
}

/// Edits the unique main-source declaration and returns the fetch identity it reads back with the active asset defaults.
pub fn edit_subscription_source(
    source: &SourceSnapshot,
    old: &Subscription,
    assets: &AssetsConfig,
    patch: &SubscriptionEdit<'_>,
) -> Result<Option<(String, Subscription)>, SourceEditError> {
    let document = managed_document(source)?;
    let Some(range) = subscription_range(&document, assets, |row| subscription_matches(row, old))?
    else {
        return Ok(None);
    };
    let entry = document
        .sections()
        .find(|root| (root.span().start..root.span().end).contains(&range.start))
        .and_then(|root| entry_at(root, range.start))
        .ok_or_else(SourceEditError::default)?;
    let mut target = old.clone();
    if let Some(name) = patch.name {
        if name.trim().is_empty() {
            return Err(SourceEditError::default());
        }
        target.name = name.to_owned();
    }
    if let Some(agent) = patch.user_agent {
        target.user_agent = agent
            .map(str::to_owned)
            .or_else(|| assets.subscription.ua.clone());
    }
    if let Some(interval) = patch.update_interval {
        target.update_interval = interval;
    }
    if let Some(cache) = patch.cache {
        target.cache = cache;
    }
    if let Some(route) = patch.route {
        target.download_detour = route.unwrap_or(&assets.route).to_owned();
    }

    let content = &source.content;
    let newline = line_ending(content);
    let indent = line_indent(content, range.start);
    let tag = |name: &str| {
        if is_bare_key(name) {
            Ok(name.to_owned())
        } else {
            quote_scalar(name, None)
        }
    };
    let mut edits = Splices::default();
    let header = Text::segment(&entry);
    let mut ua = patch.user_agent;
    let mut additions = String::new();
    let only_name = ua.is_none()
        && patch.update_interval.is_none()
        && patch.cache.is_none()
        && patch.route.is_none();
    let keep_header = header.kv().is_some_and(|(key, value)| {
        key.unquote().raw() == old.name
            && (only_name
                || value
                    .quoted_prefix()
                    .is_some_and(|url| url.span.end == range.end && url.unquote().raw() == old.url))
    });
    if entry.is_block() || keep_header {
        if let Some(name) = patch.name {
            let (key, _) = header.kv().ok_or_else(SourceEditError::default)?;
            edits.push((key.span.start..key.span.end, tag(name)?))?;
        }
    } else {
        // A scalar can also own the legacy (UA) suffix. Keep it explicit when expanding the entry.
        let value = header.kv().map_or(header, |(_, value)| value);
        if ua.is_none()
            && value.quoted_prefix().is_some()
            && content[range.clone()].trim_end().ends_with(')')
        {
            ua = Some(old.user_agent.as_deref());
        }
        edits.push((
            range.clone(),
            format!("{}: {}", tag(&target.name)?, quote_scalar(&old.url, None)?),
        ))?;
    }
    let legacy = header.kv().is_some_and(|(_, value)| value.raw().is_empty());
    for (key, change) in [
        (
            "ua",
            ua.map(|agent| agent.map(quote_dae_scalar).transpose())
                .transpose()?,
        ),
        (
            "interval",
            patch.update_interval.map(|s| Some(format!("{s}s"))),
        ),
        ("cache", patch.cache.map(|cache| Some(cache.to_string()))),
        (
            "route",
            patch
                .route
                .map(|route| route.map(quote_dae_scalar).transpose())
                .transpose()?,
        ),
        ("download_detour", patch.route.map(|_| None)),
    ] {
        let Some(replacement) = change else { continue };
        let mut fields = Vec::new();
        option_spans(&entry, &[key], legacy, &mut fields);
        if let Some(encoded) = replacement {
            if let Some((_, value)) = fields.last() {
                edits.push((value.span.start..value.span.end, encoded))?;
            } else {
                additions.push_str(&format!("{indent}    {key}: {encoded}{newline}"));
            }
        } else {
            for (text, _) in fields {
                edits.push((
                    line_of(content, text.span.start..text.span.end),
                    String::new(),
                ))?;
            }
        }
    }
    if !additions.is_empty() {
        if entry.is_block() {
            edits.push(insert_before_close(
                content, range.end, additions, newline, indent,
            ))?;
        } else {
            // A closing brace must be its own token, even when the scalar had a glued comment.
            let separator = if content[range.end..].starts_with('#') {
                " "
            } else {
                ""
            };
            edits.push((
                range.end..range.end,
                format!(" {{{newline}{additions}{indent}}}{separator}"),
            ))?;
        }
    }
    let output = edits.apply(content)?;
    let parsed = plain_document(&output)?;
    let verified = subscription_range(&parsed, assets, |row| {
        subscription_matches(row, &target)
            && row.user_agent == target.user_agent
            && row.update_interval == target.update_interval
            && row.cache == target.cache
            && row.download_detour == target.download_detour
            && row.enabled == target.enabled
            && row.sub_type == target.sub_type
    })?;
    if verified.is_none_or(|found| found.start != range.start) {
        return Err(SourceEditError::default());
    }
    Ok(Some((output, target)))
}
