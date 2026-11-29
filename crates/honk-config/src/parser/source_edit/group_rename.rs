use super::{
    SourceEditError, managed_document, quote_scalar, subgroup_name, subscription::option_spans,
};
use crate::{
    assets::AssetsConfig,
    parser::{
        self, SourceLimits,
        cursor::{BodySyntax, Segment},
        diagnostics::ParserDiagnostics,
        dns, entries, groups,
        read::{self, Text},
        routing,
        sources::SourceSnapshot,
    },
};
use std::ops::Range;

#[derive(Default)]
pub(super) struct Splices {
    replacements: Vec<(Range<usize>, String)>,
    bytes: usize,
}

impl Splices {
    pub(super) fn push(&mut self, edit: (Range<usize>, String)) -> Result<(), SourceEditError> {
        self.bytes = self.bytes.saturating_add(edit.1.len());
        if self.bytes > SourceLimits::DEFAULT.max_bytes {
            return Err(SourceEditError::size_limit());
        }
        self.replacements.push(edit);
        Ok(())
    }

    pub(super) fn apply(mut self, content: &str) -> Result<String, SourceEditError> {
        self.replacements
            .sort_by_key(|(range, _)| (range.start, range.end));
        let mut end = 0;
        let mut len = self.bytes;
        for (span, _) in &self.replacements {
            if span.start < end {
                return Err(SourceEditError::default());
            }
            len += span.start - end;
            end = span.end;
        }
        len += content.len() - end;
        if len > SourceLimits::DEFAULT.max_bytes {
            return Err(SourceEditError::size_limit());
        }
        let mut output = String::with_capacity(len);
        let mut start = 0;
        for (span, text) in self.replacements {
            output.push_str(&content[start..span.start]);
            output.push_str(&text);
            start = span.end;
        }
        output.push_str(&content[start..]);
        Ok(output)
    }
}

/// All references in this source, including declarations hidden by later sources.
pub struct RenamedSource {
    pub content: String,
    pub native_settings_changed: bool,
}

fn scalar_spelling(original: Text<'_, '_>, replacement: &str) -> Result<String, SourceEditError> {
    let preferred = original
        .quoted_prefix()
        .filter(|q| q.span == original.span)
        .and_then(|q| q.raw().chars().next());
    if preferred.is_none()
        && replacement
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '-' | '|'))
    {
        Ok(replacement.to_owned())
    } else {
        quote_scalar(replacement, preferred)
    }
}

fn rename_scalar(
    text: Text<'_, '_>,
    old: &str,
    new: &str,
    edits: &mut Splices,
) -> Result<(), SourceEditError> {
    if text.unquote().raw() == old {
        edits.push((text.span.start..text.span.end, scalar_spelling(text, new)?))?;
    }
    Ok(())
}

fn rename_field(
    block: &Segment<'_, '_>,
    key: &str,
    old: &str,
    new: &str,
    edits: &mut Splices,
) -> Result<(), SourceEditError> {
    for child in block
        .body()
        .into_iter()
        .flatten()
        .filter(|s| !s.is_block() && !s.is_ignored())
    {
        if let Some((field, value)) = Text::segment(&child).kv()
            && field.raw() == key
        {
            rename_scalar(value, old, new, edits)?;
        }
    }
    Ok(())
}

fn rename_subgroups(
    value: Text<'_, '_>,
    old: &str,
    new: &str,
    edits: &mut Splices,
) -> Result<bool, SourceEditError> {
    let mut found = false;
    for argument in groups::standalone_group_reference(value)
        .into_iter()
        .flatten()
    {
        let argument = argument.trim();
        let raw = argument.unquote().raw();
        if !raw.split([',', '|']).any(|part| part.trim() == old) {
            continue;
        }
        subgroup_name(new)?;
        found = true;
        let mut changed = String::with_capacity(raw.len());
        for part in raw.split_inclusive([',', '|']) {
            if part.trim_end_matches([',', '|']).trim() == old {
                let start = part.find(old).expect("matched subgroup");
                changed.push_str(&part[..start]);
                changed.push_str(new);
                changed.push_str(&part[start + old.len()..]);
            } else {
                changed.push_str(part);
            }
            if changed.len() > SourceLimits::DEFAULT.max_bytes {
                return Err(SourceEditError::size_limit());
            }
        }
        edits.push((
            argument.span.start..argument.span.end,
            scalar_spelling(argument, &changed)?,
        ))?;
    }
    Ok(found)
}

fn rename_subscription_entries(
    block: &Segment<'_, '_>,
    starts: &[usize],
    old: &str,
    new: &str,
    edits: &mut Splices,
) -> Result<(), SourceEditError> {
    if starts.is_empty() || !block.is_block() {
        return Ok(());
    }
    if starts[0] == block.span().start {
        let legacy = Text::segment(block)
            .kv()
            .is_some_and(|(_, v)| v.raw().is_empty());
        let mut fields = Vec::new();
        option_spans(block, "route", legacy, &mut fields);
        if legacy {
            option_spans(block, "download_detour", true, &mut fields);
        }
        for (_, value) in fields {
            rename_scalar(value, old, new, edits)?;
        }
    } else {
        for entry in block.body_with(BodySyntax::Entries).into_iter().flatten() {
            let span = entry.span();
            let range = starts.partition_point(|start| *start < span.start)
                ..starts.partition_point(|start| *start < span.end);
            rename_subscription_entries(&entry, &starts[range], old, new, edits)?;
        }
    }
    Ok(())
}

fn rename_in_group(
    group: &Segment<'_, '_>,
    old: &str,
    new: &str,
    edits: &mut Splices,
) -> Result<(), SourceEditError> {
    if let Some(header) = read::block_header(group)
        && header.raw() == old
    {
        edits.push((header.span.start..header.span.end, new.to_owned()))?;
    }
    let mut has_subgroup = false;
    for child in group
        .body()
        .into_iter()
        .flatten()
        .filter(|s| !s.is_block() && !s.is_ignored())
    {
        if let Some((key, value)) = Text::segment(&child).kv() {
            match key.raw() {
                "filter" => has_subgroup |= rename_subgroups(value, old, new, edits)?,
                "final" | "exit" => rename_scalar(value, old, new, edits)?,
                _ => {}
            }
        }
    }
    if has_subgroup {
        rename_field(group, "default", old, new, edits)?;
    }
    Ok(())
}

/// A new group name enters both declaration headers and raw routing targets. Validate those
/// grammars once, before any source can receive the replacement text.
pub struct GroupRename<'a> {
    old: &'a str,
    new: &'a str,
}

impl<'a> GroupRename<'a> {
    pub fn new(old: &'a str, new: &'a str) -> Result<Self, SourceEditError> {
        let reserved = |name: &str| {
            matches!(
                name,
                "direct" | "block" | "routing" | "must_rules" | "control_plane_routing"
            )
        };
        if old.is_empty()
            || reserved(old)
            || reserved(new)
            || new.is_empty()
            || new.trim() != new
            || new.chars().any(char::is_control)
            || quote_scalar(new, None).is_err()
        {
            return Err(SourceEditError::default());
        }
        let probe = format!("group {{\n{new} {{}}\n}}\nrouting {{\nfallback: {new}\n}}\n");
        let cfg = parser::parse_dae_config_with_detailed_diagnostics(&probe, &mut Vec::new())
            .map_err(|_| SourceEditError::default())?;
        if cfg.groups.len() != 1
            || cfg.groups[0].name != new
            || cfg.routing.default_outbound != new
            || cfg.routing.default_must
        {
            return Err(SourceEditError::default());
        }
        Ok(Self { old, new })
    }

    pub fn edit(&self, source: &SourceSnapshot) -> Result<Option<RenamedSource>, SourceEditError> {
        let (old, new) = (self.old, self.new);
        let document = managed_document(source)?;
        let mut notices = Vec::new();
        let mut diagnostics = ParserDiagnostics::new(&mut notices, source.source.clone());
        let mut edits = Splices::default();
        let mut native_settings_changed = false;
        let mut routing = Vec::new();
        for root in document.sections() {
            match root.header() {
                "group" => {
                    for group in root
                        .body_with(BodySyntax::Declarations)
                        .into_iter()
                        .flatten()
                        .filter(Segment::is_block)
                    {
                        rename_in_group(&group, old, new, &mut edits)?;
                    }
                }
                "routing" => routing.push(root),
                "dns" => {
                    for upstream in root
                        .body()
                        .into_iter()
                        .flatten()
                        .filter(|s| s.is_block() && s.header() == "upstream")
                    {
                        for line in read::child_statements(
                            &upstream,
                            &mut diagnostics,
                            BodySyntax::Statements,
                        ) {
                            if !line.has_error()
                                && let Some((_, rest)) = line.kv()
                                && let Some((at, len)) = dns::upstream_detour_separator(rest)
                            {
                                rename_scalar(
                                    rest.sub(at + len, rest.raw().len()).trim(),
                                    old,
                                    new,
                                    &mut edits,
                                )?;
                            }
                        }
                    }
                }
                "assets" => {
                    rename_field(&root, "route", old, new, &mut edits)?;
                    for child in root
                        .body()
                        .into_iter()
                        .flatten()
                        .filter(|s| s.is_block() && matches!(s.header(), "ui" | "geodata"))
                    {
                        rename_field(&child, "route", old, new, &mut edits)?;
                    }
                }
                "subscription" => {
                    let mut entries = Vec::new();
                    entries::parse_subscription_section_indexed(
                        std::slice::from_ref(&root),
                        &AssetsConfig::default(),
                        &mut diagnostics,
                        |_, span| {
                            if let Some(span) = span {
                                entries.push(span.start);
                            }
                        },
                    )
                    .map_err(|_| SourceEditError::default())?;
                    rename_subscription_entries(&root, &entries, old, new, &mut edits)?;
                }
                "experimental" => {
                    for block in root.body().into_iter().flatten().filter(Segment::is_block) {
                        match block.header() {
                            "native_api" => {
                                let count = edits.replacements.len();
                                rename_field(
                                    &block,
                                    "geodata_download_detour",
                                    old,
                                    new,
                                    &mut edits,
                                )?;
                                native_settings_changed |= edits.replacements.len() != count;
                            }
                            "clash_api" => rename_field(
                                &block,
                                "external_ui_download_detour",
                                old,
                                new,
                                &mut edits,
                            )?,
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        let mut result = Ok(());
        routing::parse_section_indexed(
            &routing,
            &mut diagnostics,
            |ordinal, stmt, outbound, must| {
                if result.is_err() || outbound != old {
                    return;
                }
                let start = if ordinal.is_some() {
                    stmt.find("->").unwrap() + 2
                } else {
                    stmt.find(":").unwrap() + 1
                };
                let target = stmt.sub(start, stmt.span.end).trim();
                let token = if must {
                    let Some(open) = source.content[target.span.start..target.span.end].rfind('(')
                    else {
                        result = Err(SourceEditError::default());
                        return;
                    };
                    target
                        .sub(target.span.start, target.span.start + open)
                        .trim()
                } else {
                    target
                };
                let span = token.span.start..token.span.end;
                result = if &source.content[span.clone()] == old {
                    edits.push((span, new.to_owned()))
                } else {
                    Err(SourceEditError::default())
                };
            },
        )
        .map_err(|_| SourceEditError::default())?;
        result?;
        if edits.replacements.is_empty() {
            return Ok(None);
        }
        Ok(Some(RenamedSource {
            content: edits.apply(&source.content)?,
            native_settings_changed,
        }))
    }
}
