//! Exact source edits use the same structural cursor and scalar spans as admission.

use std::collections::HashMap;
use std::ops::{Deref, DerefMut, Range};

use super::cursor::{BodySyntax, Document, Segment};
use super::lexer::{Source, Span};
use super::read::{self, Text};
use super::routing::IndexedRoute;
use super::sources::SourceSnapshot;
use crate::diagnostic::Severity;

mod group_rename;
mod subscription;

pub use group_rename::{GroupRename, RenamedSource};
pub use subscription::{
    SubscriptionEdit, SubscriptionOptions, append_subscription_source, edit_subscription_source,
    remove_subscription_source,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupField {
    Policy,
    Default,
    Final,
    Exit,
    Tolerance,
    IdleTimeout,
    InterruptConnections,
    TcpUdpAffinity,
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
            Self::TcpUdpAffinity => "tcp_udp_affinity",
            Self::CheckUrl => "check_url",
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum SourceEditKind {
    #[default]
    Unrepresentable,
    SizeLimit,
}

#[derive(Debug, Default, thiserror::Error)]
#[error("source cannot represent the requested edit")]
pub struct SourceEditError {
    /// Static parser/admission reason when the requested entry itself was rejected.
    pub reason: Option<&'static str>,
    kind: SourceEditKind,
}

impl SourceEditError {
    fn with_reason(reason: Option<&'static str>) -> Self {
        Self {
            reason,
            kind: SourceEditKind::Unrepresentable,
        }
    }

    fn size_limit() -> Self {
        Self {
            reason: Some("edited source exceeds the source byte limit"),
            kind: SourceEditKind::SizeLimit,
        }
    }

    pub fn is_size_limit(&self) -> bool {
        self.kind == SourceEditKind::SizeLimit
    }
}

#[derive(Default)]
struct Splices {
    replacements: Vec<(Range<usize>, String)>,
    bytes: usize,
}

impl Splices {
    fn is_empty(&self) -> bool {
        self.replacements.is_empty()
    }

    fn len(&self) -> usize {
        self.replacements.len()
    }

    fn push(&mut self, edit: (Range<usize>, String)) -> Result<(), SourceEditError> {
        self.bytes = self.bytes.saturating_add(edit.1.len());
        if self.bytes > super::SourceLimits::DEFAULT.max_bytes {
            return Err(SourceEditError::size_limit());
        }
        self.replacements.push(edit);
        Ok(())
    }

    fn apply(mut self, content: &str) -> Result<String, SourceEditError> {
        self.replacements
            .sort_by_key(|(range, _)| (range.start, range.end));
        let (end, retained) =
            self.replacements
                .iter()
                .try_fold((0usize, self.bytes), |(end, len), (span, _)| {
                    if span.end < span.start {
                        return Err(SourceEditError::default());
                    }
                    let gap = span
                        .start
                        .checked_sub(end)
                        .ok_or_else(SourceEditError::default)?;
                    let len = len
                        .checked_add(gap)
                        .ok_or_else(SourceEditError::size_limit)?;
                    Ok((span.end, len))
                })?;
        let tail = content
            .len()
            .checked_sub(end)
            .ok_or_else(SourceEditError::default)?;
        let len = retained
            .checked_add(tail)
            .ok_or_else(SourceEditError::size_limit)?;
        if len > super::SourceLimits::DEFAULT.max_bytes {
            return Err(SourceEditError::size_limit());
        }
        let mut output = String::with_capacity(len);
        let mut start = 0;
        for (span, text) in self.replacements {
            let prefix = content
                .get(start..span.start)
                .ok_or_else(SourceEditError::default)?;
            output.push_str(prefix);
            output.push_str(&text);
            start = span.end;
        }
        let suffix = content.get(start..).ok_or_else(SourceEditError::default)?;
        output.push_str(suffix);
        Ok(output)
    }
}

fn group_source_indices(documents: &[Document<'_>]) -> HashMap<String, usize> {
    documents
        .iter()
        .enumerate()
        .flat_map(|(index, document)| {
            document
                .sections()
                .filter(|root| root.header() == "group")
                .filter_map(|root| root.body_with(BodySyntax::Declarations))
                .flatten()
                .filter_map(move |group| {
                    read::block_header(&group).map(|name| (name.raw().to_owned(), index))
                })
        })
        .collect()
}

/// An exact predicate, never a caller-supplied dae expression.
#[derive(Debug)]
pub enum StaticGroupMember<'a> {
    Node(&'a str),
    Inline(&'a str),
    Subscription { tag: &'a str, name: &'a str },
    Group(&'a str),
}

impl StaticGroupMember<'_> {
    fn expression(&self) -> Result<String, SourceEditError> {
        let quote = |s: &str| quote_scalar(s, None);
        Ok(match self {
            Self::Node(name) => format!("name({})", quote(name)?),
            Self::Inline(name) => format!("!subtag(regex: '.+') && name({})", quote(name)?),
            Self::Subscription { tag, name } => {
                format!("subtag({}) && name({})", quote(tag)?, quote(name)?)
            }
            Self::Group(name) => {
                subgroup_name(name)?;
                format!("group({})", quote(name)?)
            }
        })
    }
}

fn subgroup_name(name: &str) -> Result<(), SourceEditError> {
    if name.is_empty() || name.trim() != name || name.contains([',', '|', ')', '）']) {
        Err(SourceEditError::default())
    } else {
        Ok(())
    }
}

/// `None` removes every occurrence of a scalar in the winning declaration,
/// preventing an earlier repeated scalar from becoming effective again.
pub fn edit_group_source(
    source: &SourceSnapshot,
    name: &str,
    changes: &[(GroupField, Option<String>)],
    members: Option<&[StaticGroupMember<'_>]>,
) -> Result<String, SourceEditError> {
    let document = managed_document(source)?;
    let group = document
        .sections()
        .filter(|root| root.header() == "group")
        .filter_map(|root| root.body_with(BodySyntax::Declarations))
        .flatten()
        .filter(|group| read::block_header(group).is_some_and(|header| header.raw() == name))
        .last()
        .ok_or_else(SourceEditError::default)?;
    let mut edits = Splices::default();
    let mut additions = String::new();
    let newline = line_ending(&source.content);
    let indent = line_indent(&source.content, group.header_span().start);
    for (index, (field, replacement)) in changes.iter().enumerate() {
        if changes[..index]
            .iter()
            .any(|(previous, _)| previous == field)
        {
            return Err(SourceEditError::default());
        }
        let fields: Vec<_> = scalar_statements(&group)
            .filter(|(_, key, _)| key.raw() == field.key())
            .map(|(text, _, value)| (text, value))
            .collect();
        match replacement {
            Some(value) => {
                let preferred = fields
                    .last()
                    .and_then(|(_, text)| text.raw().chars().next())
                    .filter(|quote| matches!(quote, '\'' | '"'));
                let encoded = match field {
                    GroupField::Exit => quote_dae_scalar(value),
                    GroupField::Policy
                    | GroupField::Default
                    | GroupField::Final
                    | GroupField::Tolerance
                    | GroupField::IdleTimeout
                    | GroupField::InterruptConnections
                    | GroupField::TcpUdpAffinity
                    | GroupField::CheckUrl => quote_scalar(value, preferred),
                }?;
                if let Some((_, value)) = fields.last() {
                    edits.push((value.span.start..value.span.end, encoded))?;
                } else {
                    additions.push_str(indent);
                    additions.push_str("    ");
                    additions.push_str(field.key());
                    additions.push_str(": ");
                    additions.push_str(&encoded);
                    additions.push_str(newline);
                }
            }
            None => {
                for (text, _) in fields {
                    edits.push((
                        line_of(&source.content, text.span.start..text.span.end),
                        String::new(),
                    ))?;
                }
            }
        }
    }
    if let Some(members) = members {
        if members.is_empty() {
            return Err(SourceEditError::default());
        }
        let mut members = members.iter();
        let mut filter_indent = None;
        for (text, key, value) in
            scalar_statements(&group).filter(|(_, key, _)| key.raw() == "filter")
        {
            filter_indent = filter_indent.or_else(|| {
                own_line_start(&source.content, key.span.start)
                    .map(|start| &source.content[start..key.span.start])
            });
            if let Some(member) = members.next() {
                edits.push((value.span.start..value.span.end, member.expression()?))?;
            } else {
                edits.push((
                    line_of(&source.content, text.span.start..text.span.end),
                    String::new(),
                ))?;
            }
        }
        for member in members {
            if let Some(indent) = filter_indent {
                additions.push_str(indent);
            } else {
                additions.push_str(indent);
                additions.push_str("    ");
            }
            additions.push_str("filter: ");
            additions.push_str(&member.expression()?);
            additions.push_str(newline);
            if additions.len() > super::SourceLimits::DEFAULT.max_bytes {
                return Err(SourceEditError::size_limit());
            }
        }
    }
    if !additions.is_empty() {
        edits.push(insert_before_close(
            &source.content,
            group.span().end,
            additions,
            newline,
            indent,
        ))?;
    }
    edits.apply(&source.content)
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
    let value = hops
        .iter()
        .map(|hop| quote_dae_scalar(hop))
        .collect::<Result<Vec<_>, _>>()?
        .join(" -> ");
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
    Ok(target.map(|range| remove_declaration(&source.content, range)))
}

/// Why [`remove_group_source`] removed nothing.
#[derive(Debug, thiserror::Error)]
pub enum GroupRemovalError {
    #[error(transparent)]
    Source(#[from] SourceEditError),
    /// The indices of every source declaring the name, in order, each once.
    /// Removing one declaration would let another take effect.
    #[error("group is declared more than once")]
    DeclaredMoreThanOnce(Vec<usize>),
}

/// Remove the one declaration of group `name` across `sources`, returning the
/// declaring source's index and its new text; `None` means no source declares it.
pub fn remove_group_source(
    sources: &[SourceSnapshot],
    name: &str,
) -> Result<Option<(usize, String)>, GroupRemovalError> {
    let mut found = Vec::new();
    for (index, source) in sources.iter().enumerate() {
        let document = managed_document(source)?;
        found.extend(
            document
                .sections()
                .filter(|root| root.header() == "group")
                .filter_map(|root| root.body_with(BodySyntax::Declarations))
                .flatten()
                .filter(|group| {
                    read::block_header(group).is_some_and(|header| header.raw() == name)
                })
                .map(|group| (index, group.header_span().start..group.span().end)),
        );
    }
    match found.as_slice() {
        [] => Ok(None),
        [(index, range)] => Ok(Some((
            *index,
            remove_declaration(&sources[*index].content, range.clone()),
        ))),
        _ => {
            let mut indices: Vec<usize> = found.iter().map(|(index, _)| *index).collect();
            indices.dedup();
            Err(GroupRemovalError::DeclaredMoreThanOnce(indices))
        }
    }
}

fn is_blank(byte: &u8) -> bool {
    matches!(byte, b' ' | b'\t')
}

fn line_ending(content: &str) -> &'static str {
    if content.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    }
}

fn line_indent(content: &str, offset: usize) -> &str {
    own_line_start(content, offset).map_or("", |start| &content[start..offset])
}

fn insert_before_close(
    content: &str,
    block_end: usize,
    lines: String,
    newline: &str,
    indent: &str,
) -> (Range<usize>, String) {
    let close = block_end - 1;
    match own_line_start(content, close) {
        Some(start) => (start..start, lines),
        None => (close..close, format!("{newline}{lines}{indent}")),
    }
}

fn scalar_statements<'d, 'a>(
    block: &Segment<'d, 'a>,
) -> impl Iterator<Item = (Text<'d, 'a>, Text<'d, 'a>, Text<'d, 'a>)> {
    block
        .body()
        .into_iter()
        .flatten()
        .filter(|statement| !statement.is_block() && !statement.is_ignored())
        .filter_map(|statement| {
            let text = Text::segment(&statement);
            let (key, value) = text.kv()?;
            Some((text, key, value))
        })
}

fn remove_declaration(content: &str, declaration: Range<usize>) -> String {
    let mut output = content.to_owned();
    output.replace_range(line_of(content, declaration), "");
    output
}

fn is_bare_key(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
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
    let bare = is_bare_key(name).then(|| name.to_owned());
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
    Err(SourceEditError::with_reason(reason))
}

fn append_entry(document: &Document<'_>, section: &str, entry: &str) -> String {
    let content = document.source().text();
    let newline = line_ending(content);
    let entry = entry.replace('\n', newline);
    let mut output = content.to_owned();
    if let Some(root) = document.sections().rfind(|root| root.header() == section) {
        let (at, text) = insert_before_close(
            content,
            root.span().end,
            format!("    {entry}{newline}"),
            newline,
            "",
        );
        output.insert_str(at.start, &text);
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
    let newline = line_ending(content);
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
    pub line: usize,
    pub column: usize,
    pub span: std::ops::Range<usize>,
    pub segments: Vec<std::ops::Range<usize>>,
    /// Comment-free condition display, or the whole fallback statement.
    pub expression: String,
}

#[derive(Debug, Clone, Default)]
pub struct RuleSourceList {
    pub rules: Vec<RuleSourceLocation>,
    pub fallback: Option<RuleSourceLocation>,
}

impl RuleSourceList {
    fn record(&mut self, ordinal: Option<usize>, location: RuleSourceLocation) {
        match ordinal {
            Some(ordinal) => {
                debug_assert_eq!(self.rules.len(), ordinal);
                self.rules.push(location);
            }
            None => self.fallback = Some(location),
        }
    }
}

/// One DNS rule list; `expression` holds the whole statement as written,
/// including its action.
pub type DnsRuleSources = RuleSourceList;

#[derive(Debug, Clone, Default)]
pub struct RuleSourceIndex {
    pub routing: RuleSourceList,
    pub dns_request: DnsRuleSources,
    pub dns_response: DnsRuleSources,
    pub dns_routing: DnsRuleSources,
    pub dns_node_host: DnsRuleSources,
    pub dns_resolver_responses: HashMap<String, DnsRuleSources>,
}

impl Deref for RuleSourceIndex {
    type Target = RuleSourceList;

    fn deref(&self) -> &Self::Target {
        &self.routing
    }
}

impl DerefMut for RuleSourceIndex {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.routing
    }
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
    let location_of = |span: Span, expression: String| {
        let source_index = sources
            .iter()
            .position(|source| source.source.index() == span.source)?;
        let (line, column) = documents[source_index].source().location(span.start);
        Some(RuleSourceLocation {
            source_index,
            line,
            column,
            span: span.start..span.end,
            segments: Vec::new(),
            expression,
        })
    };
    super::routing::parse_section_indexed(&sections, &mut diagnostics, |route| {
        let (statement, expression, ordinal) = match route {
            IndexedRoute::Rule {
                ordinal,
                statement,
                condition,
                ..
            } => (statement, condition, Some(ordinal)),
            IndexedRoute::Fallback { statement, .. } => (statement, statement, None),
        };
        if let Some(location) = location_of(statement.span, expression.display()) {
            result.routing.record(ordinal, location);
        }
    })
    .map_err(|_| SourceEditError::default())?;
    let dns = documents
        .iter()
        .flat_map(Document::sections)
        .filter(|section| section.header() == "dns")
        .collect::<Vec<_>>();
    use super::dns_pipeline::Table;
    super::dns::parse_section_indexed(&dns, &mut diagnostics, &mut |table, index, line, group| {
        let list = match table {
            Table::Request => &mut result.dns_request,
            Table::Response => &mut result.dns_response,
            Table::Routing => &mut result.dns_routing,
            Table::NodeHost => &mut result.dns_node_host,
            Table::Resolver(name) => result
                .dns_resolver_responses
                .entry(name.to_ascii_lowercase())
                .or_default(),
            Table::Inline => return,
        };
        let mut span = line.span;
        if let Some(last) = group.last() {
            span.end = last.span().end;
        }
        let expression = if group.len() <= 1 {
            line.trim().raw().to_owned()
        } else {
            group
                .iter()
                .map(|segment| segment.header())
                .collect::<Vec<_>>()
                .join(" ")
        };
        if let Some(mut loc) = location_of(span, expression) {
            loc.segments = if group.is_empty() {
                vec![loc.span.clone()]
            } else {
                group.iter().map(|s| s.span().start..s.span().end).collect()
            };
            list.record(index, loc);
        }
    })
    .map_err(|_| SourceEditError::default())?;
    Ok((groups, result))
}

#[cfg(test)]
mod tests;
