use super::{
    SourceEditError, Splices, managed_document, quote_scalar, scalar_statements, subgroup_name,
    subscription::option_spans,
};
use crate::{
    assets::AssetsConfig,
    parser::{
        self, SourceLimits,
        cursor::{BodySyntax, Segment},
        diagnostics::ParserDiagnostics,
        dns, entries, groups,
        read::{self, Text},
        routing::{self, IndexedRoute},
        sources::SourceSnapshot,
    },
};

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
    scalar_statements(block)
        .filter(|(_, field, _)| field.raw() == key)
        .try_for_each(|(_, _, value)| rename_scalar(value, old, new, edits))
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
        let (changed, matched) = raw.split_inclusive([',', '|']).try_fold(
            (String::with_capacity(raw.len()), false),
            |(mut out, matched), part| {
                let (body, sep) = match part.strip_suffix([',', '|']) {
                    Some(body) => (body, &part[body.len()..]),
                    None => (part, ""),
                };
                let trimmed_start = body.trim_start();
                let trimmed = trimmed_start.trim_end();
                let matched = if trimmed == old {
                    subgroup_name(new)?;
                    out.push_str(&body[..body.len() - trimmed_start.len()]);
                    out.push_str(new);
                    out.push_str(&trimmed_start[trimmed.len()..]);
                    out.push_str(sep);
                    true
                } else {
                    out.push_str(part);
                    matched
                };
                if matched && out.len() > SourceLimits::DEFAULT.max_bytes {
                    return Err(SourceEditError::size_limit());
                }
                Ok((out, matched))
            },
        )?;
        if matched {
            found = true;
            edits.push((
                argument.span.start..argument.span.end,
                scalar_spelling(argument, &changed)?,
            ))?;
        }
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
        let keys: &[&str] = if legacy {
            &["route", "download_detour"]
        } else {
            &["route"]
        };
        let mut fields = Vec::new();
        option_spans(block, keys, legacy, &mut fields);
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
    for (_, key, value) in scalar_statements(group) {
        match key.raw() {
            "filter" => has_subgroup |= rename_subgroups(value, old, new, edits)?,
            "final" | "exit" => rename_scalar(value, old, new, edits)?,
            _ => {}
        }
    }
    if has_subgroup {
        rename_field(group, "default", old, new, edits)?;
    }
    Ok(())
}

fn reserved_name(name: &str) -> bool {
    matches!(
        name,
        "direct" | "block" | "routing" | "must_rules" | "control_plane_routing"
    )
}

fn validate_group_name(name: &str) -> Result<(), SourceEditError> {
    if reserved_name(name)
        || name.is_empty()
        || name.trim() != name
        || name.chars().any(char::is_control)
        || quote_scalar(name, None).is_err()
    {
        return Err(SourceEditError::default());
    }
    let probe = format!("group {{\n{name} {{}}\n}}\nrouting {{\nfallback: {name}\n}}\n");
    let cfg = parser::parse_dae_config_with_detailed_diagnostics(&probe, &mut Vec::new())
        .map_err(|_| SourceEditError::default())?;
    if cfg.groups.len() != 1
        || cfg.groups[0].name != name
        || cfg.routing.default_outbound != name
        || cfg.routing.default_must
    {
        return Err(SourceEditError::default());
    }
    Ok(())
}

impl SourceSnapshot {
    /// Append a group with explicit members without rewriting its siblings or expanding includes.
    pub fn append_group_source(
        &self,
        name: &str,
        fields: &[(super::GroupField, String)],
        members: &[super::StaticGroupMember<'_>],
    ) -> Result<String, SourceEditError> {
        use std::fmt::Write as _;
        validate_group_name(name)?;
        if matches!(name, "asis" | "must_direct") || members.is_empty() {
            return Err(SourceEditError::default());
        }
        let mut entry = format!("{name} {{\n");
        for (field, value) in fields {
            let value = match field {
                super::GroupField::Exit => super::quote_dae_scalar(value),
                _ => quote_scalar(value, None),
            }?;
            writeln!(entry, "        {}: {value}", field.key()).unwrap();
        }
        for member in members {
            writeln!(entry, "        filter: {}", member.expression()?).unwrap();
            if entry.len() + self.content.len() > SourceLimits::DEFAULT.max_bytes {
                return Err(SourceEditError::size_limit());
            }
        }
        entry.push_str("    }");
        Ok(super::append_entry(
            &managed_document(self)?,
            "group",
            &entry,
        ))
    }
}

/// A new group name enters both declaration headers and raw routing targets. Validate those
/// grammars once, before any source can receive the replacement text.
pub struct GroupRename<'a> {
    old: &'a str,
    new: &'a str,
}

impl<'a> GroupRename<'a> {
    pub fn new(old: &'a str, new: &'a str) -> Result<Self, SourceEditError> {
        if old.is_empty() || reserved_name(old) {
            return Err(SourceEditError::default());
        }
        validate_group_name(new)?;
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
                        |_, spans| {
                            if spans.removable {
                                entries.push(spans.declaration.start);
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
                                let count = edits.len();
                                rename_field(
                                    &block,
                                    "geodata_download_detour",
                                    old,
                                    new,
                                    &mut edits,
                                )?;
                                native_settings_changed |= edits.len() != count;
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
        routing::parse_section_indexed(&routing, &mut diagnostics, |route| {
            let (target, outbound, must) = match route {
                IndexedRoute::Rule {
                    target,
                    outbound,
                    must,
                    ..
                }
                | IndexedRoute::Fallback {
                    target,
                    outbound,
                    must,
                    ..
                } => (target, outbound, must),
            };
            if result.is_err() || outbound != old {
                return;
            }
            let token = if must {
                let Some((open, _)) = target
                    .parentheses()
                    .filter(|&(_, byte)| byte == b'(')
                    .last()
                else {
                    result = Err(SourceEditError::default());
                    return;
                };
                target.sub(target.span.start, open).trim()
            } else {
                target
            };
            let span = token.span.start..token.span.end;
            result = if &source.content[span.clone()] == old {
                edits.push((span, new.to_owned()))
            } else {
                Err(SourceEditError::default())
            };
        })
        .map_err(|_| SourceEditError::default())?;
        result?;
        if edits.is_empty() {
            return Ok(None);
        }
        Ok(Some(RenamedSource {
            content: edits.apply(&source.content)?,
            native_settings_changed,
        }))
    }
}
