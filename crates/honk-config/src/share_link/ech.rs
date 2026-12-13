use crate::diagnostic::SourceRef;
use crate::error::DetailedConfigError;
use crate::node::TlsOptions;

use super::options::{Query, query_error};

pub(super) fn apply_ech(
    tls: &mut TlsOptions,
    query: &Query,
    source: &SourceRef,
) -> Result<(), DetailedConfigError> {
    if let Some(value) = query.get("ech_config").or_else(|| query.get("echconfig")) {
        let trimmed = value.trim_ascii();
        if trimmed.is_empty() {
            return Err(query_error(
                source,
                &["ech_config"],
                "invalid-config-value",
                "ECH config must not be empty",
            ));
        }
        // Static `ech_config`/`echconfig` intentionally overrides non-disable `ech`
        // values (matching Clash/sing-box static-wins semantics) while rejecting `0`/`false`.
        if let Some(ech) = query.get("ech")
            && is_ech_disable(ech)
        {
            return Err(query_error(
                source,
                &["ech_config"],
                "invalid-config-value",
                "conflicting ECH query parameters",
            ));
        }
        tls.ech_enabled = true;
        tls.ech_config = Some(trimmed.to_owned());
    } else if let Some(value) = query.get("ech") {
        let trimmed = value.trim_ascii();
        if trimmed.is_empty() || is_ech_disable(trimmed) {
            tls.ech_enabled = false;
            tls.ech_config = None;
        } else if trimmed == "1" || trimmed.eq_ignore_ascii_case("true") {
            tls.ech_enabled = true;
            tls.ech_config = None;
        } else if trimmed.contains("://") {
            return Err(query_error(
                source,
                &["ech_config"],
                "invalid-config-value",
                "unsupported or invalid ECH query parameter",
            ));
        } else {
            tls.ech_enabled = true;
            tls.ech_config = Some(trimmed.to_owned());
        }
    }
    Ok(())
}

fn is_ech_disable(value: &str) -> bool {
    let trimmed = value.trim_ascii();
    trimmed == "0" || trimmed.eq_ignore_ascii_case("false")
}
