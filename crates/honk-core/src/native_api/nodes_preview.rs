//! Parse share links without installing nodes, opening sockets or logging submitted text.

use axum::{
    extract::Request,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use honk_config::{
    diagnostic::{SettingPath, SettingSegment::Field},
    node::Node,
};
use serde::{Deserialize, Serialize};

use super::{
    ApiError, ErrorCode, body, config,
    secrets::{CredentialMatcher, ListenerSecrets, MAX_DISPLAY_NAME_BYTES, visit_node_credentials},
};

pub(crate) const PATH: &str = "/api/v1/x-honk/nodes/preview";
pub(super) const MAX_PREVIEW_LINES: usize = 1024;
const WARNINGS_PER_LINE: usize = 8;
const MAX_WARNINGS: usize = 128;
const MAX_RESPONSE_BYTES: usize = 256 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    text: String,
}

#[derive(Serialize)]
struct Importable {
    line: usize,
    name: String,
    protocol: &'static str,
    warnings: Vec<&'static str>,
}
#[derive(Serialize)]
struct Skipped {
    line: usize,
    code: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    field: Option<String>,
}

/// Only schema fields under `roots` have static names; neither a bare root nor
/// an ordinal identifies a specific setting.
pub(super) fn static_setting_field(setting: &SettingPath, roots: &[&str]) -> Option<String> {
    let [Field(root), fields @ ..] = setting.0.as_slice() else {
        return None;
    };
    if !roots.contains(root) {
        return None;
    }
    for segment in fields {
        let Field(name) = segment else { return None };
        if !name.starts_with(|c: char| c.is_ascii_lowercase())
            || !name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return None;
        }
    }
    (!fields.is_empty()).then(|| setting.to_string())
}

#[derive(Default, Serialize)]
struct Preview {
    importable: Vec<Importable>,
    skipped: Vec<Skipped>,
    importable_count: usize,
    skipped_count: usize,
    warnings_truncated: bool,
}

fn redact_name(row: &mut Importable, secrets: &ListenerSecrets, credentials: &CredentialMatcher) {
    let name = row.name.trim();
    if name.is_empty()
        || name.len() > MAX_DISPLAY_NAME_BYTES
        || row.name.chars().any(char::is_control)
        || !name
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, ' ' | '.' | '-' | '_'))
        || name.split_whitespace().any(|word| {
            word.is_ascii() && (word.len() >= 32 || super::geodata::looks_like_token(word))
        })
        || secrets.contains(&row.name)
        || credentials.is_match(name)
    {
        row.name = format!("{}-{}", row.protocol, row.line);
    } else if name.len() != row.name.len() {
        row.name = name.to_owned();
    }
}

fn preview(text: &str, secrets: &ListenerSecrets) -> Result<Preview, ApiError> {
    let mut result = Preview::default();
    let mut remaining = MAX_WARNINGS;
    let mut credentials = Vec::new();
    for (index, text) in text.lines().enumerate() {
        if index >= MAX_PREVIEW_LINES {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                ErrorCode::UnsupportedValue,
                "Preview exceeds the physical line limit",
                None,
            ));
        }
        let text = text.trim();
        if text.is_empty() {
            continue;
        }
        let line = index + 1;
        let mut warnings = Vec::new();
        let mut truncated = false;
        match Node::from_share_link_with_detailed_diagnostics_emit(text, &mut |notice| {
            if warnings.len() < WARNINGS_PER_LINE.min(remaining) {
                warnings.push(notice.code);
            } else {
                truncated = true;
            }
        }) {
            Ok(node) => {
                remaining -= warnings.len();
                result.warnings_truncated |= truncated;
                visit_node_credentials(&node, |value| {
                    credentials.push(std::borrow::Cow::Owned(value.into_owned()));
                });
                let protocol = node.protocol().as_str();
                result.importable.push(Importable {
                    line,
                    name: node.name,
                    protocol,
                    warnings,
                });
            }
            Err(error) => result.skipped.push(Skipped {
                line,
                code: error.diagnostic.code,
                field: static_setting_field(&error.diagnostic.setting, &["nodes", "config"]),
            }),
        }
    }
    let patterns = CredentialMatcher::from_values(credentials);
    for row in &mut result.importable {
        redact_name(row, secrets, &patterns);
    }
    result.importable_count = result.importable.len();
    result.skipped_count = result.skipped.len();
    Ok(result)
}

pub(crate) async fn serve(
    request: Request,
    secrets: &ListenerSecrets,
) -> Result<Response, ApiError> {
    config::json_type(&request)?;
    let bytes = body::buffered(request.into_body()).await;
    let input: Input = body::decode(&bytes, || {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            ErrorCode::InvalidRequest,
            "Invalid node preview request",
            None,
        )
    })?;
    let bytes = serde_json::to_vec(&preview(&input.text, secrets)?)
        .expect("preview contains only JSON scalars and arrays");
    if bytes.len() > MAX_RESPONSE_BYTES {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            ErrorCode::UnsupportedValue,
            "Preview exceeds the response byte limit",
            None,
        ));
    }
    Ok((
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        bytes,
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skipped_fields_are_static_paths_not_link_values_or_ordinals() {
        let input = "trojan://private-pass@hidden.example:443?security=none#private-name\ninvalid-private-link";
        let result = preview(input, &ListenerSecrets::empty()).unwrap();
        assert_eq!(
            serde_json::to_value(&result.skipped).unwrap(),
            serde_json::json!([
                {"line":1,"code":"invalid-config-value","field":"nodes.tls"},
                {"line":2,"code":"config-parse"}
            ])
        );
        for setting in [
            SettingPath(vec![]),
            SettingPath::new("nodes"),
            SettingPath::new("nodes").index(7).field("tls"),
            SettingPath::new("nodes").field("hidden.example"),
            SettingPath::new("other").field("tls"),
        ] {
            assert_eq!(static_setting_field(&setting, &["nodes", "config"]), None);
        }
    }

    #[test]
    fn preview_does_not_echo_another_lines_short_password() {
        let password = "aBx9";
        let source = format!(
            "trojan://{password}@example.invalid:443#first\nsocks5://127.0.0.1:1080#name-{password}"
        );
        let secrets = ListenerSecrets::empty();
        let result = preview(&source, &secrets).unwrap();
        assert_eq!(result.importable[1].name, "socks5-2");
        assert!(!serde_json::to_string(&result).unwrap().contains(password));
        let reversed = source.lines().rev().collect::<Vec<_>>().join("\n");
        assert_eq!(
            preview(&reversed, &secrets).unwrap().importable[0].name,
            "socks5-1"
        );
        // Unencrypted VLESS `encryption=none` and short REALITY `sid` must not redact normal names.
        let vless = "vless://11111111-2222-3333-4444-555555555555@example.invalid:443?encryption=none&security=reality&sni=example.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=01#HK-01-none";
        let benign = preview(vless, &secrets).unwrap();
        assert_eq!(benign.importable[0].name, "HK-01-none");
    }
}
