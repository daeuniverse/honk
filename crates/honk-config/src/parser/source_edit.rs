//! Exact source edits use the same structural cursor and scalar spans as admission.

use std::collections::HashMap;
use std::ops::Range;

use super::cursor::{BodySyntax, Document, Segment};
use super::lexer::Source;
use super::read::{self, Text};
use super::sources::SourceSnapshot;
use crate::diagnostic::Severity;
use crate::{assets::AssetsConfig, subscription::Subscription};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupField {
    Policy,
    Default,
    Final,
    Exit,
    Tolerance,
    IdleTimeout,
    InterruptConnections,
    CheckUrl,
}

impl GroupField {
    fn key(self) -> &'static str {
        match self {
            Self::Policy => "policy",
            Self::Default => "default",
            Self::Final => "final",
            Self::Exit => "exit",
            Self::Tolerance => "tolerance",
            Self::IdleTimeout => "idle_timeout",
            Self::InterruptConnections => "interrupt_connections",
            Self::CheckUrl => "check_url",
        }
    }
}

#[derive(Debug, Default, thiserror::Error)]
#[error("source cannot represent the requested edit")]
pub struct SourceEditError {
    /// Static parser/admission reason when the requested entry itself was rejected.
    pub reason: Option<&'static str>,
}

fn group_source_indices(documents: &[Document<'_>]) -> HashMap<String, usize> {
    let mut result = HashMap::new();
    for (index, document) in documents.iter().enumerate() {
        for root in document.sections().filter(|root| root.header() == "group") {
            if let Some(body) = root.body_with(BodySyntax::Declarations) {
                for group in body {
                    if let Some(name) = read::block_header(&group) {
                        result.insert(name.raw().to_owned(), index);
                    }
                }
            }
        }
    }
    result
}

/// `None` removes every occurrence of a scalar in the winning declaration,
/// preventing an earlier repeated scalar from becoming effective again.
pub fn edit_group_source(
    source: &SourceSnapshot,
    name: &str,
    changes: &[(GroupField, Option<String>)],
) -> Result<String, SourceEditError> {
    let document = Document::parse_attempt(
        Source::new(&source.content, source.source.clone()),
        &mut Vec::new(),
        false,
    )
    .map_err(|_| SourceEditError::default())?;
    let group = document
        .sections()
        .filter(|root| root.header() == "group")
        .filter_map(|root| root.body_with(BodySyntax::Declarations))
        .flatten()
        .filter(|group| read::block_header(group).is_some_and(|header| header.raw() == name))
        .last()
        .ok_or_else(SourceEditError::default)?;
    let mut edits: Vec<(Range<usize>, String)> = Vec::new();
    let mut additions = String::new();
    let newline = if source.content.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let line_start = source.content[..group.header_span().start]
        .rfind('\n')
        .map_or(0, |offset| offset + 1);
    let prefix = &source.content[line_start..group.header_span().start];
    let indent = if prefix
        .chars()
        .all(|character| character == ' ' || character == '\t')
    {
        prefix
    } else {
        ""
    };
    for (index, (field, replacement)) in changes.iter().enumerate() {
        if changes[..index]
            .iter()
            .any(|(previous, _)| previous == field)
        {
            return Err(SourceEditError::default());
        }
        let fields: Vec<_> = group
            .body()
            .into_iter()
            .flatten()
            .filter(|statement| !statement.is_block() && !statement.is_ignored())
            .filter_map(|statement| {
                let text = Text::segment(&statement);
                let (key, value) = text.kv()?;
                (key.raw().trim() == field.key()).then_some((text, value.trim()))
            })
            .collect();
        match replacement {
            Some(value) => {
                let preferred = fields
                    .last()
                    .and_then(|(_, text)| text.raw().chars().next())
                    .filter(|quote| matches!(quote, '\'' | '"'));
                let encoded = match field {
                    GroupField::Exit => quote_dae_scalar(value),
                    _ => quote_scalar(value, preferred),
                }?;
                if let Some((_, value)) = fields.last() {
                    edits.push((value.span.start..value.span.end, encoded));
                } else {
                    if !additions.is_empty() {
                        additions.push_str(newline);
                    }
                    additions.push_str(indent);
                    additions.push_str("    ");
                    additions.push_str(field.key());
                    additions.push_str(": ");
                    additions.push_str(&encoded);
                }
            }
            None => {
                for (text, _) in fields {
                    edits.push((
                        line_of(&source.content, text.span.start..text.span.end),
                        String::new(),
                    ));
                }
            }
        }
    }
    if !additions.is_empty() {
        let close = group.span().end - 1;
        match own_line_start(&source.content, close) {
            Some(line_start) => edits.push((line_start..line_start, additions + newline)),
            None => edits.push((
                close..close,
                format!("{newline}{additions}{newline}{indent}"),
            )),
        }
    }
    edits.sort_unstable_by_key(|(range, _)| range.start);
    if edits.windows(2).any(|pair| pair[0].0.end > pair[1].0.start) {
        return Err(SourceEditError::default());
    }
    let mut output = source.content.to_string();
    for (range, text) in edits.into_iter().rev() {
        output.replace_range(range, &text);
    }
    Ok(output)
}

fn quote_scalar(value: &str, preferred: Option<char>) -> Result<String, SourceEditError> {
    if value.chars().any(char::is_control) {
        return Err(SourceEditError::default());
    }
    for quote in preferred.into_iter().chain(['\'', '"']) {
        let candidate = format!("{quote}{value}{quote}");
        if super::lexer::quoted_end(candidate.as_bytes(), 0) == Some(candidate.len()) {
            return Ok(candidate);
        }
    }
    Err(SourceEditError::default())
}

/// Append one validated, explicitly named node without expanding includes.
/// Duplicate names or derived node identities in this source are rejected.
pub fn append_node_source(
    source: &SourceSnapshot,
    name: &str,
    link: &str,
) -> Result<String, SourceEditError> {
    append_node_entry(source, name, &quote_scalar(link, None)?, None)
}

/// Append a chain declaration with ordered hop names, leaving binding to snapshot assembly.
pub fn append_chain_node_source(
    source: &SourceSnapshot,
    name: &str,
    hops: &[String],
) -> Result<String, SourceEditError> {
    let mut value = String::new();
    for hop in hops {
        if !value.is_empty() {
            value.push_str(" -> ");
        }
        value.push_str(&quote_dae_scalar(hop)?);
    }
    append_node_entry(source, name, &value, Some(hops))
}

fn append_node_entry(
    source: &SourceSnapshot,
    name: &str,
    encoded_value: &str,
    hops: Option<&[String]>,
) -> Result<String, SourceEditError> {
    let (entry, config) = managed_entry("node", name, encoded_value, &[])?;
    let [node] = config.nodes.as_slice() else {
        return Err(SourceEditError::default());
    };
    if node.chain_hops() != hops {
        return Err(SourceEditError::default());
    }
    let document = managed_document(source)?;
    let sections = document
        .sections()
        .filter(|root| root.header() == "node")
        .collect::<Vec<_>>();
    let mut notices = Vec::new();
    let mut diagnostics =
        super::diagnostics::ParserDiagnostics::new(&mut notices, source.source.clone());
    let nodes = super::entries::parse_node_section(&sections, &mut diagnostics)
        .map_err(|_| SourceEditError::default())?;
    if nodes
        .iter()
        .any(|existing| existing.name == name || (!node.id.is_nil() && existing.id == node.id))
    {
        return Err(SourceEditError::default());
    }
    Ok(append_entry(&document, "node", &entry))
}

/// Remove the unique declaration with this parser-derived node identity.
/// `None` means this source owns no matching declaration; includes are untouched.
pub fn remove_node_source(
    source: &SourceSnapshot,
    id: uuid::Uuid,
) -> Result<Option<String>, SourceEditError> {
    remove_node_matching(source, |node| !id.is_nil() && node.id == id)
}

/// An unbound chain has no ID in the source. Match its name and ordered hops together.
pub fn remove_chain_node_source(
    source: &SourceSnapshot,
    name: &str,
    hops: &[String],
) -> Result<Option<String>, SourceEditError> {
    remove_node_matching(source, |node| {
        node.name == name && node.chain_hops() == Some(hops)
    })
}

fn remove_node_matching(
    source: &SourceSnapshot,
    matches: impl Fn(&crate::node::Node) -> bool,
) -> Result<Option<String>, SourceEditError> {
    let document = managed_document(source)?;
    let sections = document
        .sections()
        .filter(|root| root.header() == "node")
        .collect::<Vec<_>>();
    let mut notices = Vec::new();
    let mut diagnostics =
        super::diagnostics::ParserDiagnostics::new(&mut notices, source.source.clone());
    let mut target = None;
    let mut duplicate = false;
    super::entries::parse_node_section_indexed(&sections, &mut diagnostics, |node, span| {
        if matches(node) {
            duplicate |= target.replace(span.start..span.end).is_some();
        }
    })
    .map_err(|_| SourceEditError::default())?;
    if duplicate {
        return Err(SourceEditError::default());
    }
    Ok(target.map(|range| {
        let mut output = source.content.to_string();
        output.replace_range(line_of(&source.content, range), "");
        output
    }))
}

/// Per-subscription settings for a new entry; `None` keeps the default.
#[derive(Debug, Default, Clone, Copy)]
pub struct SubscriptionOptions<'a> {
    pub update_interval: Option<u64>,
    pub user_agent: Option<&'a str>,
    pub cache: Option<bool>,
}

/// Append an unfetched HTTP(S) subscription, rejecting duplicate source names.
/// Fetching and whole-candidate admission remain the coordinator's responsibility.
pub fn append_subscription_source(
    source: &SourceSnapshot,
    name: &str,
    url: &str,
    options: &SubscriptionOptions<'_>,
) -> Result<String, SourceEditError> {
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
    let (entry, config) = managed_entry("subscription", name, &quote(url)?, &fields)?;
    let [subscription] = config.subscriptions.as_slice() else {
        return Err(SourceEditError::default());
    };
    let defaults = crate::subscription::Subscription::default();
    if subscription.name != name
        || subscription.url != url
        || subscription.user_agent.as_deref() != options.user_agent
        || subscription.update_interval
            != options.update_interval.unwrap_or(defaults.update_interval)
        || subscription.cache != options.cache.unwrap_or(defaults.cache)
        || url::Url::parse(url)
            .ok()
            .is_none_or(|url| url.host_str().is_none())
    {
        return Err(SourceEditError::default());
    }
    let document = managed_document(source)?;
    let sections = document
        .sections()
        .filter(|root| root.header() == "subscription")
        .collect::<Vec<_>>();
    let mut notices = Vec::new();
    let mut diagnostics =
        super::diagnostics::ParserDiagnostics::new(&mut notices, source.source.clone());
    // Only names are compared, and they do not depend on `assets` defaults.
    let subscriptions = super::entries::parse_subscription_section(
        &sections,
        &crate::assets::AssetsConfig::default(),
        &mut diagnostics,
    )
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
    subscription: &crate::subscription::Subscription,
    assets: &crate::assets::AssetsConfig,
) -> Result<Option<String>, SourceEditError> {
    let document = managed_document(source)?;
    let range = subscription_range(&document, assets, |row| {
        subscription_matches(row, subscription)
    })?;
    Ok(range.map(|range| {
        let mut output = source.content.to_string();
        output.replace_range(line_of(&source.content, range), "");
        output
    }))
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
    let mut diagnostics =
        super::diagnostics::ParserDiagnostics::new(&mut notices, document.source().reference());
    let mut target = None;
    let mut ambiguous = false;
    super::entries::parse_subscription_section_indexed(
        &sections,
        assets,
        &mut diagnostics,
        |existing, span| {
            if matches(existing) {
                if let Some(span) = span {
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

fn option_spans<'d, 'a>(
    entry: &Segment<'d, 'a>,
    key: &str,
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
            option_spans(&child, key, legacy, fields);
        } else if !child.is_ignored()
            && let Some((field, value)) = text.kv()
            && field.raw() == key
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

    let content = &source.content;
    let newline = if content.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let indent =
        own_line_start(content, range.start).map_or("", |start| &content[start..range.start]);
    let tag = |name: &str| {
        if !name.is_empty()
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
        {
            Ok(name.to_owned())
        } else {
            quote_scalar(name, None)
        }
    };
    let mut edits = Vec::new();
    let header = Text::segment(&entry);
    let mut ua = patch.user_agent;
    let mut additions = String::new();
    let only_name = ua.is_none() && patch.update_interval.is_none() && patch.cache.is_none();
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
            edits.push((key.span.start..key.span.end, tag(name)?));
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
        ));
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
    ] {
        let Some(replacement) = change else { continue };
        let mut fields = Vec::new();
        option_spans(&entry, key, legacy, &mut fields);
        if let Some(encoded) = replacement {
            if let Some((_, value)) = fields.last() {
                edits.push((value.span.start..value.span.end, encoded));
            } else {
                additions.push_str(&format!("{indent}    {key}: {encoded}{newline}"));
            }
        } else {
            for (text, _) in fields {
                edits.push((
                    line_of(content, text.span.start..text.span.end),
                    String::new(),
                ));
            }
        }
    }
    if !additions.is_empty() {
        if entry.is_block() {
            let close = range.end - 1;
            match own_line_start(content, close) {
                Some(start) => edits.push((start..start, additions)),
                None => edits.push((close..close, format!("{newline}{additions}{indent}"))),
            }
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
            ));
        }
    }
    edits.sort_by_key(|(range, _)| range.start);
    let mut output = content.to_string();
    for (range, text) in edits.into_iter().rev() {
        output.replace_range(range, &text);
    }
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

fn is_blank(byte: &u8) -> bool {
    matches!(byte, b' ' | b'\t')
}

/// The whole line, newline included, when nothing but blanks shares it with
/// the declaration; deleting that range leaves no empty line behind.
fn line_of(content: &str, declaration: Range<usize>) -> Range<usize> {
    let bytes = content.as_bytes();
    let Some(line_start) = own_line_start(content, declaration.start) else {
        return declaration;
    };
    let mut line_end = declaration.end;
    while bytes.get(line_end).is_some_and(is_blank) {
        line_end += 1;
    }
    match &bytes[line_end..] {
        rest if rest.starts_with(b"\r\n") => line_start..line_end + 2,
        rest if rest.starts_with(b"\n") => line_start..line_end + 1,
        [] => line_start..line_end,
        _ => declaration,
    }
}

/// Start of the line when nothing but blanks precedes `offset` on it.
fn own_line_start(content: &str, offset: usize) -> Option<usize> {
    let line_start = content[..offset].rfind('\n').map_or(0, |end| end + 1);
    content[line_start..offset]
        .bytes()
        .all(|byte| is_blank(&byte))
        .then_some(line_start)
}

fn managed_document(source: &SourceSnapshot) -> Result<Document<'_>, SourceEditError> {
    Document::parse_attempt(
        Source::new(&source.content, source.source.clone()),
        &mut Vec::new(),
        false,
    )
    .map_err(|_| SourceEditError::default())
}

/// Parse one declaration, trying a bare key first and preserving the encoded dae value.
fn managed_entry(
    section: &str,
    name: &str,
    encoded_value: &str,
    fields: &[String],
) -> Result<(String, crate::Config), SourceEditError> {
    if name.trim().is_empty() {
        return Err(SourceEditError::default());
    }
    let quoted = quote_scalar(name, None).map_err(|_| SourceEditError::default())?;
    let bare = name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
        .then(|| name.to_owned());
    // A bare key that the section reads back differently (`mux`) keeps its quotes.
    let mut reason = None;
    for key in bare.into_iter().chain([quoted]) {
        let entry = if fields.is_empty() {
            format!("{key}: {encoded_value}")
        } else {
            let mut entry = format!("{key}: {encoded_value} {{");
            for field in fields {
                entry.push_str(&format!("\n        {field}"));
            }
            entry + "\n    }"
        };
        let mut diagnostics = Vec::new();
        let config = match super::parse_dae_config_with_detailed_diagnostics(
            &format!("{section} {{\n    {entry}\n}}"),
            &mut diagnostics,
        ) {
            Ok(config) => config,
            Err(error) => {
                reason = Some(error.diagnostic.message);
                continue;
            }
        };
        let names: Vec<&str> = match section {
            "node" => config.nodes.iter().map(|node| node.name.as_str()).collect(),
            _ => config
                .subscriptions
                .iter()
                .map(|subscription| subscription.name.as_str())
                .collect(),
        };
        if names != [name] {
            // A section skips an unreadable entry and records why as its last warning.
            reason = diagnostics
                .iter()
                .rev()
                .find(|diagnostic| diagnostic.severity != Severity::Info)
                .map(|diagnostic| diagnostic.message)
                .or(reason);
            continue;
        }
        match config.validate_detailed() {
            Ok(()) => return Ok((entry, config)),
            Err(error) => reason = Some(error.diagnostic.message),
        }
    }
    Err(SourceEditError { reason })
}

fn append_entry(document: &Document<'_>, section: &str, entry: &str) -> String {
    let content = document.source().text();
    let newline = if content.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let entry = entry.replace('\n', newline);
    let mut output = content.to_owned();
    if let Some(root) = document.sections().rfind(|root| root.header() == section) {
        let close = root.span().end - 1;
        match own_line_start(content, close) {
            Some(line_start) => output.insert_str(line_start, &format!("    {entry}{newline}")),
            None => output.insert_str(close, &format!("{newline}    {entry}{newline}")),
        }
    } else {
        if !content.is_empty() && !content.ends_with('\n') {
            output.push_str(newline);
        }
        output.push_str(&format!(
            "{section} {{{newline}    {entry}{newline}}}{newline}"
        ));
    }
    output
}

/// Encode `value` as a dae scalar that reads back unchanged.
fn quote_dae_scalar(value: &str) -> Result<String, SourceEditError> {
    if let Ok(quoted) = quote_scalar(value, None) {
        return Ok(quoted);
    }
    if value.chars().any(char::is_control) {
        return Err(SourceEditError::default());
    }
    // dae preserves backslashes, so adding quote escapes would change the value.
    // Only use bare text when the canonical reader sees exactly one scalar.
    let candidate = format!("global {{\nvalue: {value}\n}}\n");
    let document = plain_document(&candidate)?;
    let mut roots = document.sections();
    let root = roots.next().ok_or_else(SourceEditError::default)?;
    let mut fields = root.body().ok_or_else(SourceEditError::default)?;
    let field = fields.next().ok_or_else(SourceEditError::default)?;
    if roots.next().is_some()
        || fields.next().is_some()
        || field.is_block()
        || field.is_ignored()
        || !Text::segment(&field)
            .kv()
            .is_some_and(|(key, parsed)| key.raw() == "value" && parsed.unquote().raw() == value)
    {
        return Err(SourceEditError::default());
    }
    Ok(value.to_owned())
}

/// Remove every `secret:` of `experimental.native_api` and `.clash_api`,
/// duplicates and overridden ones included.
pub fn strip_listener_secrets(content: &str) -> Result<String, SourceEditError> {
    let document = plain_document(content)?;
    let mut ranges = Vec::new();
    for block in listener_blocks(&document) {
        for field in block.1.body().into_iter().flatten() {
            let text = Text::segment(&field);
            if text.kv().is_some_and(|(key, _)| key.raw() == "secret") {
                ranges.push(line_of(content, text.span.start..text.span.end));
            }
        }
    }
    let mut output = content.to_owned();
    for range in ranges.into_iter().rev() {
        output.replace_range(range, "");
    }
    if super::sources::contains_api_secret(&plain_document(&output)?) {
        return Err(SourceEditError::default());
    }
    Ok(output)
}

pub fn visit_listener_secret_values(
    source: &SourceSnapshot,
    mut visit: impl FnMut(&str),
) -> Result<(), SourceEditError> {
    let document = Document::parse_attempt(
        Source::new(&source.content, source.source.clone()),
        &mut Vec::new(),
        true,
    )
    .map_err(|_| SourceEditError::default())?;
    for (_, block) in listener_blocks(&document) {
        for field in block.body().into_iter().flatten() {
            if let Some((key, value)) = Text::segment(&field).kv()
                && key.raw() == "secret"
            {
                visit(value.unquote().raw());
            }
        }
    }
    Ok(())
}

/// Put listener secrets back into content without any; an empty value is not
/// written. Each goes into the last block of its API.
pub fn restore_listener_secrets(
    content: &str,
    native_api: &str,
    clash_api: &str,
) -> Result<String, SourceEditError> {
    let document = plain_document(content)?;
    if super::sources::contains_api_secret(&document) {
        return Err(SourceEditError::default());
    }
    let newline = if content.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let blocks = listener_blocks(&document);
    let mut edits = Vec::new();
    for (api, value) in [("native_api", native_api), ("clash_api", clash_api)] {
        if value.is_empty() {
            continue;
        }
        let (_, block) = blocks
            .iter()
            .rfind(|(name, _)| *name == api)
            .ok_or_else(SourceEditError::default)?;
        let entry = format!("secret: {}", quote_dae_scalar(value)?);
        let close = block.span().end - 1;
        let edit = match own_line_start(content, close) {
            Some(line_start) => {
                let indent = &content[line_start..close];
                (line_start, format!("{indent}    {entry}{newline}"))
            }
            // Fields are line-separated, so a compact block gets its own lines.
            None => (close, format!("{newline}{entry}{newline}")),
        };
        edits.push(edit);
    }
    edits.sort_unstable_by_key(|(offset, _)| *offset);
    let mut output = content.to_owned();
    for (offset, text) in edits.into_iter().rev() {
        output.insert_str(offset, &text);
    }
    Ok(output)
}

/// Join preorder sources into one document without their `include` roots,
/// which parses to the same `Config` as the tree.
pub fn inline_sources(sources: &[SourceSnapshot]) -> Result<String, SourceEditError> {
    let mut output = String::new();
    for source in sources {
        let document = managed_document(source)?;
        let mut content = source.content.to_string();
        let includes: Vec<_> = document
            .sections()
            .filter(|root| root.header() == "include")
            .map(|root| line_of(&source.content, root.span().start..root.span().end))
            .collect();
        for range in includes.into_iter().rev() {
            content.replace_range(range, "");
        }
        output.push_str(&content);
        if !output.is_empty() && !output.ends_with('\n') {
            output.push('\n');
        }
    }
    Ok(output)
}

fn plain_document(content: &str) -> Result<Document<'_>, SourceEditError> {
    let source = crate::diagnostic::DiagnosticSources::new(None).root();
    Document::parse_attempt(Source::new(content, source), &mut Vec::new(), false)
        .map_err(|_| SourceEditError::default())
}

fn listener_blocks<'d, 'a>(
    document: &'d Document<'a>,
) -> Vec<(&'d str, super::cursor::Segment<'d, 'a>)> {
    document
        .sections()
        .filter(|root| root.header() == "experimental")
        .filter_map(|root| root.body())
        .flatten()
        .filter_map(|block| {
            let name = read::block_header(&block)?.raw();
            matches!(name, "native_api" | "clash_api").then_some((name, block))
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSourceLocation {
    pub source_index: usize,
    pub bytes: Range<usize>,
    pub line: usize,
    pub column: usize,
    /// Comment-free condition display, or the whole fallback statement.
    pub expression: String,
}

#[derive(Debug, Clone, Default)]
pub struct RuleSourceIndex {
    pub rules: Vec<RuleSourceLocation>,
    pub fallback: Option<RuleSourceLocation>,
    pub dns_request: DnsRuleSources,
    pub dns_response: DnsRuleSources,
}

/// One DNS rule list; `expression` holds the whole statement as written,
/// including its action.
#[derive(Debug, Clone, Default)]
pub struct DnsRuleSources {
    pub rules: Vec<RuleSourceLocation>,
    pub fallback: Option<RuleSourceLocation>,
}

/// Index the runtime's last group declarations and the real rule parser's
/// ordinals from accepted source bytes, never display strings or file labels.
pub fn source_indices(
    sources: &[SourceSnapshot],
) -> Result<(HashMap<String, usize>, RuleSourceIndex), SourceEditError> {
    let mut notices = Vec::new();
    let documents = sources
        .iter()
        .map(|source| {
            Document::parse_attempt(
                Source::new(&source.content, source.source.clone()),
                &mut notices,
                false,
            )
            .map_err(|_| SourceEditError::default())
        })
        .collect::<Result<Vec<_>, _>>()?;
    let groups = group_source_indices(&documents);
    let sections = documents
        .iter()
        .flat_map(Document::sections)
        .filter(|section| section.header() == "routing")
        .collect::<Vec<_>>();
    let mut result = RuleSourceIndex::default();
    let Some(source) = sources.first() else {
        return Ok((groups, result));
    };
    let mut diagnostics =
        super::diagnostics::ParserDiagnostics::new(&mut notices, source.source.clone());
    super::routing::parse_section_indexed(&sections, &mut diagnostics, |ordinal, statement| {
        let span = statement.span;
        if let Some(index) = sources
            .iter()
            .position(|source| source.source.index() == span.source)
        {
            let (line, column) = documents[index].source().location(span.start);
            let location = RuleSourceLocation {
                source_index: index,
                bytes: span.start..span.end,
                line,
                column,
                expression: match ordinal {
                    Some(_) => statement.sub(span.start, statement.find("->").unwrap()),
                    None => statement,
                }
                .trim()
                .display(),
            };
            if ordinal.is_some() {
                result.rules.push(location);
            } else {
                result.fallback = Some(location);
            }
        }
    })
    .map_err(|_| SourceEditError::default())?;
    let dns = documents
        .iter()
        .flat_map(Document::sections)
        .filter(|section| section.header() == "dns")
        .collect::<Vec<_>>();
    super::dns::parse_routing_indexed(&dns, &mut diagnostics, |response, index, line| {
        let Some(source_index) = sources
            .iter()
            .position(|source| source.source.index() == line.span.source)
        else {
            return;
        };
        let (line_number, column) = documents[source_index].source().location(line.span.start);
        let location = RuleSourceLocation {
            source_index,
            bytes: line.span.start..line.span.end,
            line: line_number,
            column,
            expression: line.trim().raw().to_owned(),
        };
        let list = if response {
            &mut result.dns_response
        } else {
            &mut result.dns_request
        };
        match index {
            Some(_) => list.rules.push(location),
            None => list.fallback = Some(location),
        }
    });
    Ok((groups, result))
}

#[cfg(test)]
mod tests;
