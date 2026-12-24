//! Listener secret values that native API responses must not carry.

use honk_config::{
    Config,
    node::Node,
    parser::{SourceSnapshot, source_edit::visit_listener_secret_values},
};
use serde_json::{Value, json};
use std::borrow::Cow;
use std::collections::HashSet;

pub(super) const MAX_DISPLAY_NAME_BYTES: usize = 128;

/// Bounded Aho-Corasick credential matcher; fails closed (`is_match == true`) if construction fails.
pub(super) struct CredentialMatcher(Option<aho_corasick::AhoCorasick>);

impl CredentialMatcher {
    pub(super) fn from_values<'a>(values: impl IntoIterator<Item = Cow<'a, str>>) -> Self {
        let set: HashSet<_> = values
            .into_iter()
            .filter(|v| !v.is_empty() && v.len() <= MAX_DISPLAY_NAME_BYTES)
            .collect();
        Self(aho_corasick::AhoCorasick::new(set.iter().map(|v| v.as_bytes())).ok())
    }

    pub(super) fn from_configs(configs: &[&Config]) -> Self {
        let mut set = HashSet::<Cow<'_, str>>::new();
        for c in configs {
            set.extend(
                c.subscriptions
                    .iter()
                    .map(|s| Cow::Borrowed(s.url.as_str())),
            );
            set.extend(
                c.dns
                    .upstream
                    .iter()
                    .map(|u| Cow::Borrowed(u.address.as_str())),
            );
            for node in &c.nodes {
                visit_node_credentials(node, |v| {
                    set.insert(v);
                });
            }
        }
        Self::from_values(set)
    }

    pub(super) fn is_match(&self, text: &str) -> bool {
        self.0.as_ref().is_none_or(|matcher| matcher.is_match(text))
    }
}

/// Credential spellings that must never be copied into a display name, even from another node.
pub(super) fn visit_node_credentials<'a>(node: &'a Node, mut visit: impl FnMut(Cow<'a, str>)) {
    use base64::{
        Engine as _,
        engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD},
    };
    use honk_config::node::OutboundConfig;
    let pair = match &node.outbound {
        OutboundConfig::Shadowsocks(o) => [o.password.as_deref(), None],
        OutboundConfig::Trojan(o) => [o.password.as_deref(), None],
        OutboundConfig::Vmess(o) => [o.uuid.as_deref(), None],
        OutboundConfig::Vless(o) => [
            o.uuid.as_deref(),
            o.encryption.as_deref().filter(|_| o.is_encrypted()),
        ],
        OutboundConfig::Socks5(o) => [o.username.as_deref(), o.password.as_deref()],
        OutboundConfig::Hysteria2(o) => [o.auth.as_deref(), o.obfs.as_deref()],
        OutboundConfig::Tuic(o) => [o.uuid.as_deref(), o.password.as_deref()],
        OutboundConfig::Juicity(o) => [o.uuid.as_deref(), o.password.as_deref()],
        OutboundConfig::AnyTls(o) => [o.password.as_deref(), None],
        OutboundConfig::WireGuard(o) => {
            for key in [&o.private_key, &o.public_key, &o.preshared_key]
                .into_iter()
                .flatten()
            {
                // An unpadded spelling also matches the padded form.
                let text = STANDARD_NO_PAD.encode(key.as_bytes());
                if text.contains(['+', '/']) {
                    visit(Cow::Owned(URL_SAFE_NO_PAD.encode(key.as_bytes())));
                }
                visit(Cow::Owned(text));
            }
            [None, None]
        }
        OutboundConfig::Direct | OutboundConfig::Block | OutboundConfig::Chain(_) => [None, None],
    };
    for value in pair
        .into_iter()
        .chain(node.tls().into_iter().flat_map(|tls| {
            [
                tls.reality_public_key.as_deref(),
                tls.reality_short_id
                    .as_deref()
                    .filter(|s| s.len() >= MIN_MASKED_SECRET),
                tls.ech_config.as_deref(),
                tls.pin_sha256.as_deref(),
            ]
        }))
        .flatten()
        .filter(|s| !s.is_empty())
    {
        visit(Cow::Borrowed(value));
    }
}

/// Shorter secrets are not masked: a one-byte value would erase every
/// occurrence of that byte from every response.
pub(crate) const MIN_MASKED_SECRET: usize = 8;

/// The listener secret values a response must not carry. Building one parses every source that
/// holds an API secret, so `ConfigService` keeps the set for the accepted sources and rebuilds it
/// only when they change.
#[derive(Clone)]
pub(crate) struct ListenerSecrets {
    values: Vec<String>,
    /// Raw spellings borrow values; only distinct JSON escapes need another allocation.
    escaped: Vec<String>,
}

impl ListenerSecrets {
    pub(crate) fn new(sources: &[SourceSnapshot], native_secret: &str) -> Self {
        let mut values = Vec::new();
        if native_secret.len() >= MIN_MASKED_SECRET {
            values.push(native_secret.to_owned());
        }
        for source in sources.iter().filter(|source| source.contains_api_secret) {
            let parsed = visit_listener_secret_values(source, |_, value| {
                if value.len() >= MIN_MASKED_SECRET {
                    values.push(value.to_owned());
                }
            });
            if parsed.is_err() && !source.content.is_empty() {
                values.push(source.content.to_string());
            }
        }
        values.sort_unstable();
        values.dedup();
        values.into_iter().fold(Self::empty(), Self::push)
    }

    pub(crate) fn empty() -> Self {
        Self {
            values: Vec::new(),
            escaped: Vec::new(),
        }
    }

    pub(crate) fn from_config(config: &Config) -> Self {
        Self::empty().with_config(config)
    }

    /// Adds the effective secrets of `config`.
    pub(crate) fn with_config(self, config: &Config) -> Self {
        self.with_secret(&config.experimental.native_api.secret)
            .with_secret(&config.experimental.clash_api.secret)
    }

    /// Adds both effective secrets the configuration db holds.
    pub(crate) fn with_all(self, secrets: &super::store::db::StoredSecrets) -> Self {
        self.with_secret(&secrets.native_api)
            .with_secret(&secrets.clash_api)
    }

    pub(crate) fn with_secret(self, secret: &str) -> Self {
        if secret.len() >= MIN_MASKED_SECRET && !self.values.iter().any(|value| value == secret) {
            return self.push(secret.to_owned());
        }
        self
    }

    fn push(mut self, value: String) -> Self {
        let quoted = serde_json::to_string(&value).expect("listener secret is a string");
        let escaped = &quoted[1..quoted.len() - 1];
        if escaped != value {
            self.escaped.push(escaped.to_owned());
        }
        self.values.push(value);
        self
    }

    fn spellings(&self) -> impl Iterator<Item = &str> {
        self.values
            .iter()
            .chain(self.escaped.iter())
            .map(String::as_str)
    }

    pub(crate) fn contains(&self, text: &str) -> bool {
        self.spellings().any(|secret| text.contains(secret))
    }

    /// Whether any occurrence in `text` shares a byte with `range`.
    pub(crate) fn overlaps(&self, text: &str, range: std::ops::Range<usize>) -> bool {
        self.spellings().any(|secret| {
            occurrences(text, secret)
                .any(|start| start < range.end && range.start < start + secret.len())
        })
    }

    /// Whether any spelling occurs more often in `after` than in `before`.
    pub(crate) fn more_in(&self, before: &str, after: &str) -> bool {
        self.spellings()
            .any(|secret| occurrences(after, secret).count() > occurrences(before, secret).count())
    }

    pub(crate) fn mask_borrowed<'a>(&self, text: &'a str) -> std::borrow::Cow<'a, str> {
        if self.contains(text) {
            std::borrow::Cow::Owned(self.mask(text).0)
        } else {
            std::borrow::Cow::Borrowed(text)
        }
    }

    pub(crate) fn mask(&self, text: &str) -> (String, bool) {
        if !self.contains(text) {
            return (text.to_owned(), false);
        }
        let mut hidden = vec![false; text.len()];
        for secret in self.spellings() {
            for start in occurrences(text, secret) {
                hidden[start..start + secret.len()].fill(true);
            }
        }
        let mut masked = String::new();
        let mut hiding = false;
        for (index, character) in text.char_indices() {
            if hidden[index] {
                if !hiding {
                    masked.push_str("<redacted>");
                }
                if matches!(character, '\r' | '\n') {
                    masked.push(character);
                }
            } else {
                masked.push(character);
            }
            hiding = hidden[index];
        }
        (masked, true)
    }

    fn mask_display(&self, value: &mut Value) -> bool {
        let Some(text) = value.as_str() else {
            return false;
        };
        if !self.contains(text) {
            return false;
        }
        let (masked, changed) = self.mask(text);
        *value = json!(masked);
        changed
    }

    pub(in crate::native_api) fn mask_value(&self, value: &mut Value) -> bool {
        let masked = match value {
            Value::Array(values) => values
                .iter_mut()
                .fold(false, |masked, value| self.mask_value(value) | masked),
            Value::Object(values) => values.iter_mut().fold(false, |masked, (key, value)| {
                let changed = if matches!(
                    key.as_str(),
                    "expression"
                        | "rule_expression"
                        | "domain"
                        | "server"
                        | "pname"
                        | "src_mac"
                        | "outbound"
                        | "routed_outbound"
                        | "effective_outbound"
                        | "leaf_node_name"
                        | "member_name"
                        | "target"
                        | "name"
                        | "subscription_tag"
                        | "icon"
                        | "check_url"
                        | "final_outbound"
                        | "exit"
                        | "from_upstream"
                        | "upstream"
                        | "resolver"
                        | "file"
                        | "path"
                        | "absolute_path"
                        | "url_redacted"
                        | "source_redacted"
                ) {
                    self.mask_display(value)
                } else if matches!(key.as_str(), "chain" | "hops")
                    && let Some(chain) = value.as_array_mut()
                {
                    chain
                        .iter_mut()
                        .fold(false, |masked, value| self.mask_display(value) | masked)
                } else {
                    self.mask_value(value)
                };
                changed | masked
            }),
            _ => false,
        };
        if masked && let Some(object) = value.as_object_mut() {
            if object.contains_key("trace_status") {
                object.insert("trace_status".into(), json!("partial"));
            }
            if let Some(trace) = object.get_mut("trace").and_then(Value::as_object_mut) {
                trace.insert("status".into(), json!("partial"));
                if let Some(missing) = trace.get_mut("missing").and_then(Value::as_array_mut)
                    && !missing.contains(&json!("redacted"))
                {
                    missing.push(json!("redacted"));
                }
            }
        }
        masked
    }
}

/// Start of every occurrence of the nonempty `secret`, overlapping ones included.
fn occurrences<'a>(text: &'a str, secret: &'a str) -> impl Iterator<Item = usize> + 'a {
    let mut offset = 0;
    std::iter::from_fn(move || {
        let start = offset + text[offset..].find(secret)?;
        offset = start + text[start..].chars().next()?.len_utf8();
        Some(start)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::SystemTime;

    #[test]
    fn listener_masking_preserves_wire_identifiers_and_enums() {
        let mut value = json!({
            "id": "12345678-abcd-1234-abcd-123456789012",
            "next_cursor": "12345678-abcd-1234-abcd-123456789012:1",
            "network": "tcp",
            "chain": ["node-with-secret"],
            "server": "with-secret.example",
            "hops": ["node-with-secret", "exit-with-secret"],
            "config": {"exit": "exit-with-secret"},
            "trace_status": "complete",
            "trace": {"status": "complete", "missing": [], "steps": [
                {"chain": "traffic", "rule_id": "instance-1:2:rule:0", "expression": "pname(node-with-secret)"}
            ]}
        });
        let original = value.clone();
        assert!(ListenerSecrets::new(&[], "with-secret").mask_value(&mut value));
        assert_eq!(value["id"], original["id"]);
        assert_eq!(value["next_cursor"], original["next_cursor"]);
        assert_eq!(value["network"], "tcp");
        assert_eq!(value["chain"][0], "node-<redacted>");
        assert_eq!(value["server"], "<redacted>.example");
        assert_eq!(value["hops"], json!(["node-<redacted>", "exit-<redacted>"]));
        assert_eq!(value["config"]["exit"], "exit-<redacted>");
        assert_eq!(value["trace"]["steps"][0]["chain"], "traffic");
        assert_eq!(value["trace"]["steps"][0]["rule_id"], "instance-1:2:rule:0");
        assert_eq!(value["trace_status"], "partial");
        assert_eq!(value["trace"]["missing"], json!(["redacted"]));
        let mut value = json!({"network": "tcp", "expression": "pname(tcpsecret)"});
        assert!(ListenerSecrets::new(&[], "tcpsecret").mask_value(&mut value));
        assert_eq!(value["network"], "tcp");
        assert_eq!(value["expression"], "pname(<redacted>)");
        assert_eq!(
            ListenerSecrets::new(&[], "abababab").mask("ababababab"),
            ("<redacted>".into(), true)
        );
        // Below the minimum a secret is left alone rather than shredding common substrings.
        assert_eq!(
            ListenerSecrets::new(&[], "tcp").mask("l4proto(tcp)"),
            ("l4proto(tcp)".into(), false)
        );
        let secret = "quoted\"token";
        let mut value = json!({"expression": format!("pname({secret:?})")});
        assert!(ListenerSecrets::new(&[], secret).mask_value(&mut value));
        assert_eq!(value["expression"], "pname(\"<redacted>\")");
    }

    #[test]
    fn malformed_credential_source_is_withheld_without_panicking() {
        let content = "experimental { native_api { secret: 'unfinished\n";
        let source = honk_config::parser::SourceSnapshot {
            path: PathBuf::from("/config/auth.dae"),
            content: Arc::from(content),
            parent: None,
            source: honk_config::diagnostic::DiagnosticSources::new(None).root(),
            contains_api_secret: true,
            loaded_at: SystemTime::now(),
        };
        let sources = [source];
        let secrets = super::ListenerSecrets::new(&sources, "listener-token");
        assert_eq!(secrets.mask(content), ("<redacted>\n".into(), true));
        assert_eq!(
            secrets.mask(&format!("before\n{content}after")),
            ("before\n<redacted>\nafter".into(), true)
        );
        assert_eq!(
            secrets.mask("ordinary content"),
            ("ordinary content".into(), false)
        );
    }

    #[test]
    fn more_in_counts_raw_escaped_and_overlapping_occurrences() {
        let raw = ListenerSecrets::new(&[], "listener-token");
        for (before, after, expected) in [
            ("plain", "listener-token", true),
            ("listener-token", "listener-token", false),
            ("listener-token", "listener-token listener-token", true),
            ("listener-token listener-token", "listener-token", false),
        ] {
            assert_eq!(raw.more_in(before, after), expected, "{before} -> {after}");
        }
        let quoted = ListenerSecrets::new(&[], "quoted\"token");
        let escaped = r#"quoted\"token"#;
        let doubled = format!("{escaped} {escaped}");
        for (before, after, expected) in [
            ("plain", escaped, true),
            (escaped, escaped, false),
            (escaped, doubled.as_str(), true),
        ] {
            assert_eq!(
                quoted.more_in(before, after),
                expected,
                "{before} -> {after}"
            );
        }
        let overlapping = ListenerSecrets::new(&[], "abababab");
        assert!(overlapping.more_in("abababab", "ababababab"));
        assert!(!overlapping.more_in("ababababab", "ababababab"));
        assert!(!overlapping.more_in("ababababab", "abababab"));
        let short = ListenerSecrets::new(&[], "short");
        assert!(!short.more_in("", "short short"));
    }
}
