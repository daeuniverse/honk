use std::collections::{BTreeMap, HashMap};

use super::compat::{CompatFacts, Declarations, Key};
use super::{BodySyntax, Document, Source, SourceEditError, SourceSnapshot, Span, read};
use crate::parser::{diagnostics::ParserDiagnostics, dns, entries, routing};
use crate::{dns::DnsUpstream, types::DnsProtocol};

/// One-based lines and UTF-8 byte columns, ending just after the last source byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub struct SourceSpan {
    pub start_line: usize,
    pub start_column: usize,
    pub end_line: usize,
    pub end_column: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceLocation {
    pub source_index: usize,
    pub span: SourceSpan,
}

#[derive(Clone, Copy, Debug)]
pub struct SectionAnchor {
    pub source_index: usize,
    pub section_span: SourceSpan,
    pub insert_at: SourceSpan,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSourceLocation {
    pub location: SourceLocation,
    pub byte_span: std::ops::Range<usize>,
    pub segments: Vec<std::ops::Range<usize>>,
    pub expression: String,
}

#[derive(Clone, Debug, Default)]
pub struct RuleSourceList {
    pub rules: Vec<RuleSourceLocation>,
    pub fallback: Option<RuleSourceLocation>,
    pub fallback_anchor: Option<SectionAnchor>,
}

impl RuleSourceList {
    fn record(&mut self, ordinal: Option<usize>, location: RuleSourceLocation) {
        match ordinal {
            Some(i) => {
                debug_assert_eq!(self.rules.len(), i);
                self.rules.push(location);
            }
            None => self.fallback = Some(location),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct SubscriptionLocation {
    pub declaration: SourceLocation,
    pub ua_span: Option<SourceSpan>,
}

/// Only authority fields go into the index. Paths, queries, fragments, userinfo and SNI do not.
#[derive(Clone, Debug, serde::Serialize)]
pub struct UpstreamDisplay {
    pub scheme: DnsProtocol,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub path_present: bool,
}

impl UpstreamDisplay {
    pub fn from_upstream(upstream: &DnsUpstream) -> Self {
        let base = upstream.address.split(['?', '#']).next().unwrap_or("");
        let (authority, path_present) = base
            .split_once('/')
            .map_or((base, false), |(host, _)| (host, true));
        let default_port = match upstream.protocol {
            DnsProtocol::Udp | DnsProtocol::Tcp => 53,
            DnsProtocol::Tls | DnsProtocol::Quic => 853,
            DnsProtocol::Https | DnsProtocol::H3 => 443,
        };
        let authority = authority.rsplit('@').next().unwrap_or("").trim();
        let (host, port) = if let Ok(ip) = authority.parse::<std::net::IpAddr>() {
            (Some(ip.to_string()), Some(default_port))
        } else {
            // Parse just the authority rather than letting malformed URL text become a display host.
            let parsed = url::Url::parse(&format!("dns://{authority}")).ok();
            match parsed
                .as_ref()
                .and_then(|url| Some((url.host()?, url.port().unwrap_or(default_port))))
            {
                Some((url::Host::Ipv6(ip), port)) => (Some(ip.to_string()), Some(port)),
                Some((host, port)) => (Some(host.to_string()), Some(port)),
                None => (None, None),
            }
        };
        Self {
            scheme: upstream.protocol,
            host,
            port,
            path_present,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct SourceIndex {
    pub compatibility: CompatFacts,
    pub routing: RuleSourceList,
    pub dns_request: RuleSourceList,
    pub dns_response: RuleSourceList,
    pub dns_routing: RuleSourceList,
    pub dns_node_host: RuleSourceList,
    pub dns_resolver_responses: HashMap<String, RuleSourceList>,
    pub groups: HashMap<String, SourceLocation>,
    /// Ordinal in the parser's emitted subscription list, unchanged by ID reconciliation.
    pub subscriptions: Vec<SubscriptionLocation>,
    pub upstreams: BTreeMap<String, (SourceLocation, UpstreamDisplay)>,
}

impl SourceIndex {
    pub fn build(sources: &[SourceSnapshot]) -> Result<Self, SourceEditError> {
        let mut notices = Vec::new();
        let mut documents = Vec::with_capacity(sources.len());
        for source in sources {
            documents.push(
                Document::parse_attempt(
                    Source::new(&source.content, source.source.clone()),
                    &mut notices,
                    false,
                )
                .map_err(|_| SourceEditError::default())?,
            );
        }
        Self::from_documents(&documents)
    }

    pub(in crate::parser) fn from_documents(
        documents: &[Document<'_>],
    ) -> Result<Self, SourceEditError> {
        let mut index = Self::default();
        let Some(first) = documents.first() else {
            return Ok(index);
        };
        let mut ordinals = HashMap::with_capacity(documents.len());
        for (i, doc) in documents.iter().enumerate() {
            if ordinals
                .insert(doc.source().reference().index(), i)
                .is_some()
            {
                return Err(SourceEditError::default());
            }
        }
        let mut notices = Vec::new();
        let locate = |span: Span| {
            let source_index = ordinals[&span.source];
            let source = documents[source_index].source();
            let (start_line, start_column) = source.location(span.start);
            let (end_line, end_column) = source.location(span.end);
            SourceLocation {
                source_index,
                span: SourceSpan {
                    start_line,
                    start_column,
                    end_line,
                    end_column,
                },
            }
        };
        let anchor = |span: Span| {
            let location = locate(span);
            // Braced and compact blocks both end in the lexer's closing `}` byte.
            let close = span.end - 1;
            SectionAnchor {
                source_index: location.source_index,
                section_span: location.span,
                insert_at: locate(Span {
                    start: close,
                    end: close,
                    ..span
                })
                .span,
            }
        };
        let mut compat = Declarations::default();
        let mut diagnostics = ParserDiagnostics::new(&mut notices, first.source().reference());
        let (mut routes, mut dns_sections, mut subs) = (Vec::new(), Vec::new(), Vec::new());
        for section in documents.iter().flat_map(Document::sections) {
            match section.header() {
                "global" => compat.fields("global", &section, locate, &mut diagnostics),
                "datapath" | "experimental" => {
                    for block in section
                        .body()
                        .into_iter()
                        .flatten()
                        .filter(|b| b.is_block())
                    {
                        let path = match (section.header(), block.header()) {
                            ("datapath", "tun") => "datapath.tun",
                            ("experimental", "native_api") => "experimental.native_api",
                            ("experimental", "clash_api") => "experimental.clash_api",
                            _ => continue,
                        };
                        compat.fields(path, &block, locate, &mut diagnostics);
                    }
                }
                "routing" => {
                    index.routing.fallback_anchor = Some(anchor(section.span()));
                    routes.push(section);
                }
                "dns" => dns_sections.push(section),
                "subscription" => subs.push(section),
                "group" => {
                    for group in section
                        .body_with(BodySyntax::Declarations)
                        .into_iter()
                        .flatten()
                    {
                        if let Some(name) = read::block_header(&group) {
                            compat.group(name.raw(), &group, locate);
                            index
                                .groups
                                .insert(name.raw().to_owned(), locate(group.span()));
                        }
                    }
                }
                _ => {}
            }
        }
        routing::parse_section_indexed(&routes, &mut diagnostics, |route| {
            let (statement, expression, ordinal) = match route {
                routing::IndexedRoute::Rule {
                    ordinal,
                    statement,
                    condition,
                    ..
                } => (statement, condition, Some(ordinal)),
                routing::IndexedRoute::Fallback { statement, .. } => (statement, statement, None),
            };
            index.routing.record(
                ordinal,
                RuleSourceLocation {
                    location: locate(statement.span),
                    byte_span: statement.span.start..statement.span.end,
                    segments: std::iter::once(statement.span.start..statement.span.end).collect(),
                    expression: expression.display(),
                },
            );
        })
        .map_err(|_| SourceEditError::default())?;
        use crate::parser::dns_pipeline::Table;
        let mut dns_rules = |table: Table<'_>,
                             ordinal: Option<usize>,
                             line: super::read::Text<'_, '_>,
                             group: &[super::Segment<'_, '_>]| {
            let list = match table {
                Table::Request => &mut index.dns_request,
                Table::Response => &mut index.dns_response,
                Table::Routing => &mut index.dns_routing,
                Table::NodeHost => &mut index.dns_node_host,
                Table::Resolver(name) => index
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
            let byte_span = span.start..span.end;
            let segments = if group.is_empty() {
                vec![byte_span.clone()]
            } else {
                group.iter().map(|s| s.span().start..s.span().end).collect()
            };
            list.record(
                ordinal,
                RuleSourceLocation {
                    location: locate(span),
                    byte_span,
                    segments,
                    expression,
                },
            );
        };
        let mut dns_sections_meta = Vec::new();
        dns::parse_section_observed(
            &dns_sections,
            &mut diagnostics,
            &mut dns_rules,
            |event| match event {
                dns::IndexedDns::Bind(span) => compat.host_field(Key::Bind, locate(span)),
                dns::IndexedDns::Upstream(upstream, span, folded) => {
                    let name = upstream.name.to_ascii_lowercase();
                    compat.upstream(&name, folded, locate(span));
                    dns_sections_meta.push((
                        None,
                        Some((
                            name,
                            (locate(span), UpstreamDisplay::from_upstream(upstream)),
                        )),
                    ));
                }
                dns::IndexedDns::Section(response, span) => {
                    dns_sections_meta.push((Some((response, anchor(span))), None));
                }
            },
        )
        .map_err(|_| SourceEditError::default())?;
        for (section, upstream) in dns_sections_meta {
            if let Some((response, section_anchor)) = section {
                let list = if response {
                    &mut index.dns_response
                } else {
                    &mut index.dns_request
                };
                list.fallback_anchor = Some(section_anchor);
            }
            if let Some((name, entry)) = upstream {
                index.upstreams.insert(name, entry);
            }
        }
        for list in [
            &mut index.routing,
            &mut index.dns_request,
            &mut index.dns_response,
        ] {
            if list.fallback.is_some() {
                list.fallback_anchor = None;
            }
        }
        entries::parse_subscription_section_indexed(
            &subs,
            &Default::default(),
            &mut diagnostics,
            |_, spans| {
                index.subscriptions.push(SubscriptionLocation {
                    declaration: locate(spans.declaration),
                    ua_span: spans.ua.map(|span| locate(span).span),
                });
            },
        )
        .map_err(|_| SourceEditError::default())?;
        index.compatibility = compat.finish();
        Ok(index)
    }
}
