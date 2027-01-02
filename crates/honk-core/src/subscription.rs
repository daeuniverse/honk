//! Subscription manager for fetching and parsing proxy subscription URLs.
//!
//! Downloaded bodies, persisted bodies and local tool inputs share format
//! detection and indexed admission. Wire dialects decode directly into typed node drafts.

use honk_config::diagnostic::{
    DetailedDiagnostic, DiagnosticSources, SafeValue, SettingPath, SettingSegment, Severity,
    finish_attempt, report_detailed_diagnostics,
};
use honk_config::error::{DetailedConfigError, ErrorCategory};
use honk_config::node::{DraftError, Node, NodeDraft, OutboundConfig};
use honk_config::options::base64_decode_flexible;
use honk_config::subscription::Subscription;
use honk_config::types::{NodeProtocol, SubscriptionType};

mod clash;
mod json;
mod network;
mod records;
pub(crate) mod route;
mod settings;
pub(crate) mod store;
pub(crate) mod supervisor;
mod yaml_budget;

pub(crate) use settings::SubscriptionSettings;

pub use store::SubscriptionStore;
pub(crate) use store::same_subscription_fetch_identity;
pub(crate) use store::{LegacySubscriptionStore, legacy_store_roots, prune_bodies};

pub(crate) use route::{failure_code, failure_stage};
pub(crate) use supervisor::SubscriptionMergeReply;
pub(crate) use supervisor::{
    AuthorizedSubscription, SubscriptionAuthorizations, SubscriptionSupervisor,
    SubscriptionSupervisorHandle, drop_nodes_published_elsewhere, same_subscription_worker_set,
    validate_subscription_ids,
};

/// Bounds what a hostile or broken origin can make honk buffer before parsing.
const MAX_SUBSCRIPTION_BYTES: usize = 8 * 1024 * 1024;

const MAX_SUBSCRIPTION_REDIRECTS: usize = 5;
pub(crate) const REDIRECT_DOWNGRADE: &str = "redirect_downgrade";

/// How long a whole subscription fetch, its redirects included, may take.
const SUBSCRIPTION_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

#[derive(Clone, Copy, Debug)]
pub(crate) enum SubscriptionFormat {
    Clash,
    SingBox,
    Sip008,
    Uri,
    Records,
}

struct ParsedSubscription {
    nodes: Vec<Node>,
    format: SubscriptionFormat,
}

type FieldError = (Option<&'static str>, &'static str);

fn physical_draft(name: String, server: String, port: u16, outbound: OutboundConfig) -> NodeDraft {
    let address = format!("{server}:{port}");
    let name = if name.trim().is_empty() {
        format!("{}-{address}", outbound.protocol().as_str())
    } else {
        name
    };
    NodeDraft(Node {
        name,
        host: server,
        address,
        port,
        outbound,
        ..Node::default()
    })
}

fn finish_import(
    mut draft: NodeDraft,
    subscription_id: Option<uuid::Uuid>,
) -> Result<Node, FieldError> {
    draft.0.subscription_id = subscription_id;
    let wireguard = draft.0.wireguard().is_some();
    draft.finish_with(
        |node| {
            if let Some(config) = node.wireguard() {
                config.check().map_err(|(_, reason)| (None, reason))?;
                return Ok(());
            }
            let (password, cipher) = match &node.outbound {
                OutboundConfig::Shadowsocks(c) => (Some(&c.password), Some(&c.encryption)),
                OutboundConfig::Trojan(c) => (Some(&c.password), None),
                OutboundConfig::Juicity(c) => (Some(&c.password), None),
                OutboundConfig::AnyTls(c) => (Some(&c.password), None),
                _ => (None, None),
            };
            if [password, cipher]
                .into_iter()
                .flatten()
                .any(|v| v.as_deref().is_none_or(|s| s.trim().is_empty()))
            {
                return Err((None, "required proxy credential is missing"));
            }
            Ok(())
        },
        |error| match error {
            DraftError::Field(field, reason) => (Some(field), reason),
            DraftError::Invalid(_) if wireguard => (None, "invalid WireGuard endpoint settings"),
            DraftError::Invalid(_) => (None, "invalid imported node protocol settings"),
        },
    )
}

const QUIC_DISABLE_MTU_KEYS: &[&str] = &[
    "disable-mtu-discovery",
    "disable_mtu_discovery",
    "disable-path-mtu-discovery",
    "disable_path_mtu_discovery",
    "disablePathMTUDiscovery",
];

fn requires_tls(protocol: NodeProtocol) -> bool {
    matches!(
        protocol,
        NodeProtocol::Trojan
            | NodeProtocol::Hysteria2
            | NodeProtocol::Tuic
            | NodeProtocol::Juicity
            | NodeProtocol::AnyTLS
    )
}

// Decode every dialect claim before reporting admission failure. Multiple invalid settings
// retain schema order, not whichever field happened to be consumed first.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum AdmissionField {
    Plugin,
    TlsSupport,
    Udp,
    Server,
    Port,
    MandatoryTls,
    Credential,
    Packet,
    Network,
    Reality,
    Alpn,
    Window,
    Mtu,
}

#[derive(Default)]
struct AdmissionError(Option<(AdmissionField, &'static str)>);

impl AdmissionError {
    fn reject(&mut self, field: AdmissionField, reason: &'static str) {
        if self.0.is_none_or(|(first, _)| field < first) {
            self.0 = Some((field, reason));
        }
    }

    fn field<T>(&mut self, field: AdmissionField, parsed: Result<T, &'static str>) -> Option<T> {
        parsed.map_err(|reason| self.reject(field, reason)).ok()
    }

    fn finish(self) -> Result<(), &'static str> {
        self.0.map_or(Ok(()), |(_, reason)| Err(reason))
    }
}

/// One source entry retained only until the common admission pass consumes it.
#[derive(Debug)]
struct IndexedOutcome {
    ordinal: usize,
    line: Option<usize>,
    path: &'static str,
    kind: IndexedOutcomeKind,
}

// Consumed synchronously, never queued: boxing would allocate once per imported node.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
enum IndexedOutcomeKind {
    Node(Node),
    Malformed((Option<&'static str>, &'static str)),
    Unsupported((Option<&'static str>, &'static str)),
    Profile(&'static str),
    Diagnostic(DetailedDiagnostic),
}

impl IndexedOutcome {
    fn node(ordinal: usize, path: &'static str, node: Node) -> Self {
        Self {
            ordinal,
            line: None,
            path,
            kind: IndexedOutcomeKind::Node(node),
        }
    }

    fn parsed(
        ordinal: usize,
        path: &'static str,
        result: Result<Node, (Option<&'static str>, &'static str)>,
    ) -> Self {
        match result {
            Ok(node) => Self::node(ordinal, path, node),
            Err(error @ (_, reason)) => Self {
                ordinal,
                line: None,
                path,
                kind: if reason.contains("unsupported") {
                    IndexedOutcomeKind::Unsupported(error)
                } else {
                    IndexedOutcomeKind::Malformed(error)
                },
            },
        }
    }

    fn malformed(ordinal: usize, path: &'static str, reason: &'static str) -> Self {
        Self {
            ordinal,
            line: None,
            path,
            kind: IndexedOutcomeKind::Malformed((None, reason)),
        }
    }

    fn unsupported(ordinal: usize, path: &'static str, reason: &'static str) -> Self {
        Self {
            ordinal,
            line: None,
            path,
            kind: IndexedOutcomeKind::Unsupported((None, reason)),
        }
    }

    fn profile(ordinal: usize, path: &'static str, reason: &'static str) -> Self {
        Self {
            ordinal,
            line: None,
            path,
            kind: IndexedOutcomeKind::Profile(reason),
        }
    }
}

const MAX_SUBSCRIPTION_DIAGNOSTICS: usize = 128;

struct AdmissionOwner<'a> {
    source: honk_config::diagnostic::SourceRef,
    diagnostics: &'a mut Vec<DetailedDiagnostic>,
    nodes: Vec<Node>,
    seen: std::collections::HashMap<uuid::Uuid, usize>,
    retained: usize,
    omitted: usize,
}

impl<'a> AdmissionOwner<'a> {
    fn new(
        source: &honk_config::diagnostic::SourceRef,
        diagnostics: &'a mut Vec<DetailedDiagnostic>,
    ) -> Self {
        Self {
            source: source.clone(),
            diagnostics,
            nodes: Vec::new(),
            seen: std::collections::HashMap::new(),
            retained: 0,
            omitted: 0,
        }
    }

    fn emit(&mut self, outcome: IndexedOutcome) {
        let IndexedOutcome {
            ordinal,
            line,
            path,
            kind,
        } = outcome;
        match kind {
            IndexedOutcomeKind::Node(node) => {
                if node.shadowsocks().is_some_and(|config| {
                    config
                        .plugin
                        .as_deref()
                        .is_some_and(|value| !value.trim().is_empty())
                        || config
                            .plugin_opts
                            .as_deref()
                            .is_some_and(|value| !value.trim().is_empty())
                }) {
                    self.emit_indexed(
                        "unsupported-subscription-entry",
                        Severity::Warning,
                        ordinal,
                        line,
                        path,
                        (
                            None,
                            "subscription node uses an unsupported proxy plugin; ignored",
                        ),
                    );
                } else if let Some(first) = self.seen.get(&node.id).copied() {
                    if self.reserve() {
                        let mut diagnostic = indexed_diagnostic(
                            "duplicate-subscription-entry",
                            Severity::Warning,
                            &self.source,
                            ordinal,
                            line,
                            path,
                            "duplicate endpoint identity; retaining the first usable entry",
                        );
                        diagnostic.related_indices.push(first);
                        self.diagnostics.push(diagnostic);
                    }
                } else {
                    self.seen.insert(node.id, ordinal);
                    self.nodes.push(node);
                }
            }
            IndexedOutcomeKind::Malformed(error) => self.emit_indexed(
                "malformed-subscription-entry",
                Severity::Warning,
                ordinal,
                line,
                path,
                error,
            ),
            IndexedOutcomeKind::Unsupported(error) => self.emit_indexed(
                "unsupported-subscription-entry",
                Severity::Warning,
                ordinal,
                line,
                path,
                error,
            ),
            IndexedOutcomeKind::Profile(reason) => self.emit_indexed(
                "subscription-profile-entry",
                Severity::Info,
                ordinal,
                line,
                path,
                (None, reason),
            ),
            IndexedOutcomeKind::Diagnostic(mut diagnostic) => {
                diagnostic.terminal = false;
                if self.reserve() {
                    diagnostic.source = self.source.clone();
                    diagnostic.setting.0.splice(
                        ..1,
                        [SettingSegment::Field(path), SettingSegment::Index(ordinal)],
                    );
                    diagnostic.entry_index = Some(ordinal);
                    diagnostic.line = line;
                    diagnostic.span = None;
                    diagnostic.span_end = None;
                    diagnostic.byte_column = None;
                    self.diagnostics.push(diagnostic);
                }
            }
        }
    }

    fn emit_indexed(
        &mut self,
        code: &'static str,
        severity: Severity,
        ordinal: usize,
        line: Option<usize>,
        path: &'static str,
        (field, message): (Option<&'static str>, &'static str),
    ) {
        if self.reserve() {
            let mut diagnostic =
                indexed_diagnostic(code, severity, &self.source, ordinal, line, path, message);
            if let Some(field) = field {
                diagnostic.setting.0.push(SettingSegment::Field(field));
            }
            self.diagnostics.push(diagnostic);
        }
    }

    fn reserve(&mut self) -> bool {
        if self.retained < MAX_SUBSCRIPTION_DIAGNOSTICS {
            self.retained += 1;
            true
        } else {
            self.omitted += 1;
            false
        }
    }

    fn finish_diagnostics(&mut self) {
        if self.omitted != 0 {
            self.diagnostics.push(DetailedDiagnostic::warning(
                "subscription-diagnostics-truncated",
                self.source.clone(),
                SettingPath::new("subscription").field("entries"),
                SafeValue::Ordinal(self.omitted),
                "subscription diagnostics were truncated; valid entries were retained",
            ));
        }
    }

    fn finish(mut self) -> Result<Vec<Node>, DetailedConfigError> {
        self.finish_diagnostics();
        if self.nodes.is_empty() {
            return Err(subscription_error(self.source, "empty-subscription-body"));
        }
        Ok(self.nodes)
    }
}

/// A hostname that resolves to a private address is not detected here; this
/// only refuses a destination the redirect states outright.
fn has_private_literal_host(url: &url::Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    // Canonicalized first: an IPv4-mapped literal such as `::ffff:127.0.0.1`
    // otherwise takes the IPv6 branch, where it is neither loopback nor local.
    match host.parse::<std::net::IpAddr>().map(|ip| ip.to_canonical()) {
        Ok(std::net::IpAddr::V4(address)) => {
            address.is_loopback()
                || address.is_private()
                || address.is_link_local()
                || address.is_unspecified()
        }
        Ok(std::net::IpAddr::V6(address)) => {
            address.is_loopback()
                || address.is_unique_local()
                || address.is_unicast_link_local()
                || address.is_unspecified()
        }
        Err(_) => false,
    }
}

fn check_subscription_redirect(
    origin: &url::Url,
    previous: &url::Url,
    next: &url::Url,
    subscription: &Subscription,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        matches!(next.scheme(), "http" | "https"),
        "unsupported subscription redirect scheme"
    );
    if previous.scheme() == "https" && next.scheme() == "http" {
        return Err(route::DownloadFailed::new(subscription, REDIRECT_DOWNGRADE, None).into());
    }
    anyhow::ensure!(
        !has_private_literal_host(next) || has_private_literal_host(origin),
        "subscription redirected to a private address"
    );
    Ok(())
}

/// Only admitted redirects inherit headers; credentials and Host must not cross origins.
fn follow_subscription_redirect(
    previous: &url::Url,
    next: &url::Url,
    headers: &mut http::HeaderMap,
) {
    use http::header;

    if previous.host_str() != next.host_str()
        || previous.port_or_known_default() != next.port_or_known_default()
        || previous.scheme() != next.scheme()
    {
        for name in [
            header::AUTHORIZATION,
            header::COOKIE,
            header::HeaderName::from_static("cookie2"),
            header::WWW_AUTHENTICATE,
            header::PROXY_AUTHORIZATION,
            header::HOST,
        ] {
            headers.remove(name);
        }
    }
    let mut referer = previous.clone();
    let _ = referer.set_username("");
    let _ = referer.set_password(None);
    referer.set_fragment(None);
    if let Ok(value) = header::HeaderValue::from_str(referer.as_str()) {
        headers.insert(header::REFERER, value);
    }
}

const SUBSCRIPTION_STORE_DIR: &str = ".sub";
pub(crate) const DEFAULT_SUBSCRIPTION_USER_AGENT: &str =
    concat!("honk/", env!("CARGO_PKG_VERSION"));

pub(crate) fn effective_subscription_user_agent(sub: &Subscription) -> &str {
    sub.user_agent
        .as_deref()
        .filter(|value| !value.is_empty())
        .unwrap_or(DEFAULT_SUBSCRIPTION_USER_AGENT)
}

fn subscription_client() -> anyhow::Result<crate::marked_http::Client> {
    crate::marked_http::Client::new()
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct SubscriptionUserinfo {
    pub(crate) upload: Option<u64>,
    pub(crate) download: Option<u64>,
    pub(crate) total: Option<u64>,
    pub(crate) expire: Option<u64>,
}

fn parse_subscription_userinfo(header: &str) -> SubscriptionUserinfo {
    let mut userinfo = SubscriptionUserinfo::default();
    for pair in header.split(';') {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        let Ok(value) = value.trim().parse::<u64>() else {
            continue;
        };
        match key.trim() {
            "upload" => userinfo.upload = Some(value),
            "download" => userinfo.download = Some(value),
            "total" => userinfo.total = (value != 0).then_some(value),
            "expire" => userinfo.expire = (value != 0).then_some(value),
            _ => {}
        }
    }
    userinfo
}

async fn fetch_body(
    client: &crate::marked_http::Client,
    sub: &Subscription,
) -> anyhow::Result<(Vec<u8>, SubscriptionUserinfo)> {
    fetch_following(sub, route::Hop::Direct(client)).await
}

/// The User-Agent and configured headers every subscription request sends.
fn subscription_request_headers(sub: &Subscription) -> anyhow::Result<http::HeaderMap> {
    let mut headers = http::HeaderMap::new();
    headers.insert(
        http::header::USER_AGENT,
        effective_subscription_user_agent(sub).parse()?,
    );
    for header in &sub.headers {
        headers.append(
            http::HeaderName::from_bytes(header.key.as_bytes())?,
            header.value.parse()?,
        );
    }
    Ok(headers)
}

/// One deadline covers the entire redirect chain, whether direct or routed.
async fn fetch_following(
    sub: &Subscription,
    mut hop: route::Hop<'_>,
) -> anyhow::Result<(Vec<u8>, SubscriptionUserinfo)> {
    let deadline = tokio::time::Instant::now() + SUBSCRIPTION_TIMEOUT;
    let mut url = url::Url::parse(&sub.url)?;
    let mut headers = subscription_request_headers(sub)?;
    // Userinfo becomes Basic auth unless a configured Authorization wins.
    crate::marked_http::normalize_url(&mut url, &mut headers)?;
    let origin = url.clone();
    for redirects in 0..=MAX_SUBSCRIPTION_REDIRECTS {
        let (reply, via) = hop.get(sub, &url, &headers, deadline).await?;
        if crate::marked_http::followed_redirect(reply.status)
            && let Some(location) = reply.location
        {
            // The bound comes first, so a hop past it fails the same way
            // whatever its Location holds.
            anyhow::ensure!(
                redirects < MAX_SUBSCRIPTION_REDIRECTS,
                "subscription redirected too many times"
            );
            let mut next = url.join(location.to_str()?)?;
            // Redirect userinfo must not restore credentials after an origin change.
            let _ = next.set_username("");
            let _ = next.set_password(None);
            check_subscription_redirect(&origin, &url, &next, sub)?;
            follow_subscription_redirect(&url, &next, &mut headers);
            url = next;
            continue;
        }
        if reply.status.is_client_error() || reply.status.is_server_error() {
            return Err(route::DownloadFailed::status(sub, reply.status, via).into());
        }
        let userinfo = reply
            .subscription_userinfo
            .as_ref()
            .and_then(|header| header.to_str().ok())
            .map(parse_subscription_userinfo)
            .unwrap_or_default();
        return Ok((reply.body.to_vec(), userinfo));
    }
    unreachable!("redirect bound checked before following");
}

async fn fetch_stopped(stop: &mut Option<tokio::sync::watch::Receiver<bool>>) {
    match stop {
        Some(stop) => {
            let _ = stop.wait_for(|stopped| *stopped).await;
        }
        None => std::future::pending().await,
    }
}

enum SubscriptionHttp {
    Shared(crate::marked_http::Client),
    Owned(network::SubscriptionNetwork),
}

/// Manager for fetching and parsing proxy subscriptions.
pub struct SubscriptionManager {
    http: SubscriptionHttp,
    /// Set once routing is up; routed fetches fail until then.
    routing: std::sync::OnceLock<route::Routing>,
}

impl SubscriptionManager {
    pub fn new() -> anyhow::Result<Self> {
        Ok(Self {
            http: SubscriptionHttp::Shared(subscription_client()?),
            routing: std::sync::OnceLock::new(),
        })
    }

    async fn new_owned() -> anyhow::Result<Self> {
        let network = network::SubscriptionNetwork::new()?;
        network.ready().await?;
        Ok(Self {
            http: SubscriptionHttp::Owned(network),
            routing: std::sync::OnceLock::new(),
        })
    }

    /// Hands routed fetches the outbounds user traffic uses.
    pub(crate) fn route_through(&self, routing: route::Routing) {
        let _ = self.routing.set(routing);
    }

    async fn pause_network(&self) -> anyhow::Result<()> {
        if let SubscriptionHttp::Owned(network) = &self.http {
            network.pause().await?;
        }
        Ok(())
    }

    /// Fetch a subscription URL and parse its contents into a list of nodes.
    pub async fn fetch(&self, sub: &Subscription) -> anyhow::Result<Vec<Node>> {
        self.fetch_and_store(sub, None).await
    }
    pub async fn fetch_and_store(
        &self,
        sub: &Subscription,
        store: Option<&SubscriptionStore>,
    ) -> anyhow::Result<Vec<Node>> {
        let mut diagnostics = Vec::new();
        let result = self
            .fetch_and_store_with_diagnostics(sub, store, &mut diagnostics)
            .await;
        report_detailed_diagnostics(&diagnostics);
        result
    }

    /// Body acceptance and persistence precede, and are independent of, runtime publication.
    pub async fn fetch_and_store_with_diagnostics(
        &self,
        sub: &Subscription,
        store: Option<&SubscriptionStore>,
        diagnostics: &mut Vec<DetailedDiagnostic>,
    ) -> anyhow::Result<Vec<Node>> {
        let start = diagnostics.len();
        let (parsed, content, _) = self.fetch_content(sub, diagnostics, None).await?;
        Self::persist_content(sub, store, content, diagnostics, start).await;
        Ok(parsed.nodes)
    }

    async fn fetch_content(
        &self,
        sub: &Subscription,
        diagnostics: &mut Vec<DetailedDiagnostic>,
        mut stop: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> anyhow::Result<(ParsedSubscription, String, SubscriptionUserinfo)> {
        let (body, userinfo) = if route::direct(sub) {
            match &self.http {
                SubscriptionHttp::Shared(client) => tokio::select! {
                    biased;
                    _ = fetch_stopped(&mut stop) => anyhow::bail!("subscription fetch cancelled"),
                    reply = fetch_body(client, sub) => reply?,
                },
                SubscriptionHttp::Owned(network) => network.fetch(sub, stop).await?,
            }
        } else {
            let routing = self.routing.get().ok_or_else(|| {
                anyhow::anyhow!("subscription '{}': routing is not ready yet", sub.name)
            })?;
            let hop = route::Hop::Routed {
                routing,
                original: None,
            };
            tokio::select! {
                biased;
                _ = fetch_stopped(&mut stop) => anyhow::bail!("subscription fetch cancelled"),
                reply = fetch_following(sub, hop) => reply?,
            }
        };
        let content = finish_attempt(
            String::from_utf8(body).map_err(|_| {
                subscription_error(
                    DiagnosticSources::new(None).root(),
                    "invalid-subscription-encoding",
                )
            }),
            diagnostics,
        )?;
        let parsed = parse_subscription(sub, &content, diagnostics)?;
        Ok((parsed, content, userinfo))
    }

    async fn persist_content(
        sub: &Subscription,
        store: Option<&SubscriptionStore>,
        content: String,
        diagnostics: &mut Vec<DetailedDiagnostic>,
        start: usize,
    ) {
        if let Some(store) = store
            && store.store_content(sub, content).await.is_err()
        {
            let source = diagnostics.get(start).map_or_else(
                || DiagnosticSources::new(None).root(),
                |diagnostic| diagnostic.source.sources().root(),
            );
            diagnostics.push(DetailedDiagnostic::warning(
                "subscription-store-write-failed",
                source,
                SettingPath::new("subscription").field("store"),
                SafeValue::Redacted,
                "subscription body accepted but could not be persisted",
            ));
        }
    }
}

/// Parse a fetched or locally supplied subscription body using its shape.
pub fn parse_subscription_content(sub: &Subscription, content: &str) -> anyhow::Result<Vec<Node>> {
    let mut diagnostics = Vec::new();
    let result = parse_subscription_content_with_diagnostics(sub, content, &mut diagnostics);
    report_detailed_diagnostics(&diagnostics);
    result.map_err(|error| anyhow::anyhow!(error.to_string()))
}

/// Parse a subscription body while retaining redacted, indexed entry outcomes.
pub fn parse_subscription_content_with_diagnostics(
    sub: &Subscription,
    content: &str,
    diagnostics: &mut Vec<DetailedDiagnostic>,
) -> Result<Vec<Node>, DetailedConfigError> {
    parse_subscription(sub, content, diagnostics).map(|parsed| parsed.nodes)
}

fn parse_subscription(
    sub: &Subscription,
    content: &str,
    diagnostics: &mut Vec<DetailedDiagnostic>,
) -> Result<ParsedSubscription, DetailedConfigError> {
    let source = DiagnosticSources::new(None).root();
    let result = parse_subscription_content_attempt(sub, content, &source, diagnostics);
    finish_attempt(result, diagnostics)
}

fn parse_subscription_content_attempt(
    sub: &Subscription,
    content: &str,
    source: &honk_config::diagnostic::SourceRef,
    diagnostics: &mut Vec<DetailedDiagnostic>,
) -> Result<ParsedSubscription, DetailedConfigError> {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    let decoded = if matches!(
        sub.sub_type,
        SubscriptionType::Simple | SubscriptionType::Custom
    ) {
        decode_subscription_body(content)
    } else {
        None
    };
    let source = if decoded.is_some() {
        source.sources().add(None, Some(source.index()))
    } else {
        source.clone()
    };
    let content = match decoded.as_deref() {
        Some(bytes) => std::str::from_utf8(bytes)
            .map_err(|_| subscription_error(source.clone(), "invalid-subscription-encoding"))?,
        None => content,
    };
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    let mut owner = AdmissionOwner::new(&source, diagnostics);
    let result = match sub.sub_type {
        SubscriptionType::Sip008 => {
            parse_sip008_subscription(content, Some(sub.id), |outcome| owner.emit(outcome))
        }
        SubscriptionType::Clash => {
            parse_clash_subscription(content, Some(sub.id), |outcome| owner.emit(outcome))
                .map(|()| SubscriptionFormat::Clash)
        }
        SubscriptionType::Simple | SubscriptionType::Custom => {
            parse_auto_subscription(content, Some(sub.id), |outcome| owner.emit(outcome))
        }
    };
    let format = result.map_err(|error| {
        if error
            .downcast_ref::<yaml_budget::YamlError>()
            .is_some_and(yaml_budget::YamlError::is_limit)
        {
            tracing::warn!(subscription = %sub.name, %error, "Rejected subscription YAML body");
        }
        owner.finish_diagnostics();
        subscription_error(source, "invalid-subscription-body")
    })?;
    Ok(ParsedSubscription {
        nodes: owner.finish()?,
        format,
    })
}

fn subscription_error(
    source: honk_config::diagnostic::SourceRef,
    code: &'static str,
) -> DetailedConfigError {
    DetailedConfigError::new(
        ErrorCategory::Parse,
        code,
        source,
        SettingPath::new("subscription"),
        match code {
            "invalid-subscription-encoding" => "subscription body is not valid UTF-8",
            "invalid-subscription-body" => {
                "subscription body could not be parsed in a supported format"
            }
            "empty-subscription-body" => "subscription body contains no usable nodes",
            _ => "subscription body could not be accepted",
        },
    )
}

fn indexed_diagnostic(
    code: &'static str,
    severity: Severity,
    source: &honk_config::diagnostic::SourceRef,
    ordinal: usize,
    line: Option<usize>,
    path: &'static str,
    message: &'static str,
) -> DetailedDiagnostic {
    let mut diagnostic = DetailedDiagnostic::warning(
        code,
        source.clone(),
        SettingPath::new(path).index(ordinal),
        SafeValue::Ordinal(ordinal),
        message,
    );
    diagnostic.severity = severity;
    diagnostic.entry_index = Some(ordinal);
    diagnostic.line = line;
    diagnostic
}
fn parse_sip008_subscription(
    content: &str,
    subscription_id: Option<uuid::Uuid>,
    emit: impl FnMut(IndexedOutcome),
) -> anyhow::Result<SubscriptionFormat> {
    let value = parse_structured_value(content)?;
    match &value {
        serde_yaml::Value::Sequence(_) => {
            json::emit_json_subscription(value, subscription_id, emit)
        }
        serde_yaml::Value::Mapping(root)
            if yaml_value(root, "servers").is_some()
                && yaml_value(root, "outbounds").is_none()
                && yaml_value(root, "endpoints").is_none()
                && yaml_value(root, "proxies").is_none() =>
        {
            json::emit_json_subscription(value, subscription_id, emit)
        }
        _ => anyhow::bail!("invalid SIP008 subscription shape"),
    }
}

fn parse_structured_value(content: &str) -> Result<serde_yaml::Value, yaml_budget::YamlError> {
    let content = content.trim_start().trim_start_matches('\u{feff}');
    // YAML's quoted-scalar decoder does not accept JSON UTF-16 surrogate pairs.
    if let Ok(value) = serde_json::from_str(content) {
        return Ok(value);
    }
    yaml_budget::parse_yaml(content)
}

fn parse_auto_subscription(
    text: &str,
    subscription_id: Option<uuid::Uuid>,
    mut emit: impl FnMut(IndexedOutcome),
) -> anyhow::Result<SubscriptionFormat> {
    if text.trim().is_empty() {
        anyhow::bail!("empty subscription body");
    }
    if let Some(format) = parse_structured_subscription(text, subscription_id, &mut emit)? {
        return Ok(format);
    }
    let has_uri = text.lines().map(str::trim).any(|line| {
        line.split_once("://").is_some_and(|(scheme, _)| {
            !scheme.is_empty()
                && scheme
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
        })
    });
    if has_uri {
        parse_uri_subscription(text, subscription_id, emit).map(|()| SubscriptionFormat::Uri)
    } else {
        records::parse_record_subscription(text, subscription_id, emit)
            .map(|()| SubscriptionFormat::Records)
    }
}

fn parse_structured_subscription(
    text: &str,
    subscription_id: Option<uuid::Uuid>,
    emit: &mut impl FnMut(IndexedOutcome),
) -> anyhow::Result<Option<SubscriptionFormat>> {
    let value = match parse_structured_value(text) {
        Ok(value) => value,
        Err(error) if error.is_limit() => return Err(error.into()),
        Err(_) => {
            let first = text
                .lines()
                .map(str::trim)
                .find(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with(';'))
                .unwrap_or_default();
            let ini_header = first
                .strip_prefix('[')
                .and_then(|line| line.strip_suffix(']'))
                .is_some_and(|name| {
                    !name.is_empty()
                        && name.chars().all(|ch| {
                            ch.is_ascii_alphanumeric()
                                || ch.is_ascii_whitespace()
                                || matches!(ch, '_' | '-')
                        })
                });
            if first.starts_with('{')
                || (first.starts_with('[') && !ini_header)
                || ["proxies:", "outbounds:", "endpoints:", "servers:"]
                    .iter()
                    .any(|key| first.starts_with(key))
            {
                anyhow::bail!("malformed structured subscription");
            }
            return Ok(None);
        }
    };
    if let serde_yaml::Value::Mapping(root) = &value
        && let Some(proxies) = yaml_value(root, "proxies").and_then(serde_yaml::Value::as_sequence)
    {
        emit_clash_proxies(proxies, subscription_id, &mut *emit);
        return Ok(Some(SubscriptionFormat::Clash));
    }
    match value {
        serde_yaml::Value::Mapping(_) | serde_yaml::Value::Sequence(_) => {
            json::emit_json_subscription(value, subscription_id, &mut *emit).map(Some)
        }
        _ => Ok(None),
    }
}
fn parse_uri_subscription(
    text: &str,
    subscription_id: Option<uuid::Uuid>,
    mut emit: impl FnMut(IndexedOutcome),
) -> anyhow::Result<()> {
    for (index, uri) in text.lines().enumerate() {
        let uri = uri.trim();
        if uri.is_empty()
            || ["#", ";", "//"]
                .iter()
                .any(|prefix| uri.starts_with(prefix))
        {
            continue;
        }
        let ordinal = index + 1;
        if ["REMARKS=", "STATUS="]
            .iter()
            .any(|prefix| uri.starts_with(prefix))
        {
            let mut outcome =
                IndexedOutcome::profile(ordinal, "entries", "subscription profile metadata");
            outcome.line = Some(ordinal);
            emit(outcome);
            continue;
        }
        let result = Node::from_share_link_with_detailed_diagnostics_emit(uri, &mut |diagnostic| {
            emit(IndexedOutcome {
                ordinal,
                line: Some(ordinal),
                path: "entries",
                kind: IndexedOutcomeKind::Diagnostic(diagnostic),
            });
        });
        match result {
            Ok(mut node) => {
                node.subscription_id = subscription_id;
                let mut outcome = IndexedOutcome::node(ordinal, "entries", node);
                outcome.line = Some(ordinal);
                emit(outcome);
            }
            Err(error) => {
                let mut diagnostic = *error.diagnostic;
                diagnostic.code = if error.category == ErrorCategory::UnknownProtocol {
                    "unsupported-subscription-entry"
                } else {
                    "malformed-subscription-entry"
                };
                diagnostic.terminal = false;
                diagnostic.severity = Severity::Warning;
                emit(IndexedOutcome {
                    ordinal,
                    line: Some(ordinal),
                    path: "entries",
                    kind: IndexedOutcomeKind::Diagnostic(diagnostic),
                });
            }
        }
    }
    Ok(())
}

fn decode_subscription_body(input: &str) -> Option<Vec<u8>> {
    use std::borrow::Cow;

    let input = input.trim();
    if input.bytes().any(|byte| {
        !byte.is_ascii_alphanumeric()
            && !byte.is_ascii_whitespace()
            && !matches!(byte, b'+' | b'/' | b'-' | b'_' | b'=')
    }) {
        return None;
    }
    let compact: Cow<'_, str> = if input.bytes().any(|byte| byte.is_ascii_whitespace()) {
        Cow::Owned(
            input
                .chars()
                .filter(|ch| !ch.is_ascii_whitespace())
                .collect(),
        )
    } else {
        Cow::Borrowed(input)
    };
    base64_decode_flexible(&compact)
}

fn yaml_value<'a>(mapping: &'a serde_yaml::Mapping, key: &str) -> Option<&'a serde_yaml::Value> {
    mapping.get(key)
}

#[cfg(test)]
fn parse_clash_proxies(
    proxies: &[serde_yaml::Value],
    subscription_id: Option<uuid::Uuid>,
) -> anyhow::Result<Vec<Node>> {
    let mut nodes = Vec::new();
    emit_clash_proxies(proxies, subscription_id, |outcome| {
        if let IndexedOutcomeKind::Node(node) = outcome.kind {
            nodes.push(node);
        }
    });
    if nodes.is_empty() {
        anyhow::bail!("no supported proxies found in Clash subscription");
    }
    Ok(nodes)
}

fn emit_clash_proxies(
    proxies: &[serde_yaml::Value],
    subscription_id: Option<uuid::Uuid>,
    mut emit: impl FnMut(IndexedOutcome),
) {
    for (index, proxy) in proxies.iter().enumerate() {
        let ordinal = index + 1;
        let outcome = match proxy.as_mapping() {
            None => {
                IndexedOutcome::malformed(ordinal, "proxies", "Clash proxy entry must be an object")
            }
            Some(mapping) => IndexedOutcome::parsed(
                ordinal,
                "proxies",
                clash::parse_clash_proxy(mapping, subscription_id),
            ),
        };
        emit(outcome);
    }
}

fn parse_clash_subscription(
    content: &str,
    subscription_id: Option<uuid::Uuid>,
    emit: impl FnMut(IndexedOutcome),
) -> anyhow::Result<()> {
    let yaml = parse_structured_value(content)?;
    let proxies = yaml
        .get("proxies")
        .and_then(serde_yaml::Value::as_sequence)
        .ok_or_else(|| anyhow::anyhow!("no 'proxies' array found in Clash YAML"))?;
    emit_clash_proxies(proxies, subscription_id, emit);
    Ok(())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod store_tests;
