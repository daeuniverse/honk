use serde_yaml::{Mapping, Value};

use super::super::{put, take_optional_string};
use super::{reject_active_remainder, take_bool};

pub(super) fn active(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Mapping(ech) => ech
            .get("enabled")
            .is_some_and(|enabled| !matches!(enabled, Value::Null | Value::Bool(false))),
        _ => true,
    }
}

pub(super) fn normalize(value: Value, proxy: &mut Mapping) -> Result<(), &'static str> {
    if matches!(value, Value::Null) {
        return Ok(());
    }
    let Value::Mapping(mut ech) = value else {
        return Err("sing-box ECH settings must be an object");
    };
    if !take_bool(&mut ech, "enabled")?.unwrap_or(false) {
        return Ok(());
    }
    let raw_config = ech.remove("config");
    let config_path = take_optional_string(&mut ech, "config_path")?;
    let query_server_name = take_optional_string(&mut ech, "query_server_name")?;
    reject_active_remainder(&ech, "unsupported sing-box ECH settings")?;
    if config_path
        .as_deref()
        .is_some_and(|path| !path.trim().is_empty())
    {
        return Err("unsupported sing-box ECH config_path");
    }

    let config = match raw_config {
        None | Some(Value::Null) => None,
        Some(Value::String(value)) => parse_ech_configs_pem(value.lines())?,
        Some(Value::Sequence(items)) => {
            if !items.iter().all(Value::is_string) {
                return Err("sing-box ECH config must be a string or string array");
            }
            let iter = items.iter().filter_map(Value::as_str).flat_map(str::lines);
            parse_ech_configs_pem(iter)?
        }
        Some(_) => return Err("sing-box ECH config must be a string or string array"),
    };
    if config.is_none()
        && query_server_name
            .as_deref()
            .is_some_and(|name| !name.trim().is_empty())
    {
        return Err("unsupported sing-box ECH query_server_name");
    }
    let mut options = Mapping::new();
    put(&mut options, "enable", Value::Bool(true));
    if let Some(config) = config {
        put(&mut options, "config", Value::String(config));
    }
    put(proxy, "ech-opts", Value::Mapping(options));
    Ok(())
}

fn parse_ech_configs_pem<'a>(
    lines: impl Iterator<Item = &'a str>,
) -> Result<Option<String>, &'static str> {
    const BEGIN: &str = "-----BEGIN ECH CONFIGS-----";
    const END: &str = "-----END ECH CONFIGS-----";

    let mut lines = lines.map(|line| line.strip_suffix('\r').unwrap_or(line));
    let mut saw_begin = false;
    for line in &mut lines {
        if line.trim().is_empty() {
            continue;
        }
        if line == BEGIN {
            saw_begin = true;
            break;
        }
        return Err("sing-box ECH config must be a single ECH CONFIGS PEM block");
    }
    if !saw_begin {
        return Ok(None);
    }

    let mut compact = String::new();
    let mut saw_end = false;
    for line in &mut lines {
        if line == END {
            saw_end = true;
            break;
        }
        if line.contains(':') {
            return Err("sing-box ECH config PEM headers are unsupported");
        }
        for ch in line.chars() {
            if ch.is_ascii_whitespace() {
                continue;
            }
            if compact.len() + ch.len_utf8() > honk_config::node::MAX_ECH_CONFIG_BASE64_LEN {
                return Err("sing-box ECH config exceeds maximum size");
            }
            compact.push(ch);
        }
    }
    if !saw_end || compact.is_empty() {
        return Err("sing-box ECH config must be a single ECH CONFIGS PEM block");
    }
    if lines.any(|line| !line.trim().is_empty()) {
        return Err("sing-box ECH config must contain only one ECH CONFIGS PEM block");
    }
    Ok(Some(compact))
}
