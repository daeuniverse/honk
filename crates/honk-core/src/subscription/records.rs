//! Adapters for the comma-separated records emitted by Surge-family clients.
//!
//! Named and Quantumult X records have different credential and security precedence.

#[cfg(test)]
use super::Node;
use super::clash::{fields as scalars, options::vless_packet_options};
use super::{AdmissionError, AdmissionField as At, finish_import, physical_draft, requires_tls};
use super::{IndexedOutcome, QUIC_DISABLE_MTU_KEYS};
use honk_config::node::{NodeDraft, OutboundConfig, StreamTransportOptions, VlessUdpEncoding};
use honk_config::options::vocab::{packet_network, stream_transport, vmess_cipher};
use honk_config::types::NodeProtocol;

mod fields;
use fields::{Field, split_fields};
mod options;
use options::{
    RecordOptions, take_any_active, take_any_matching, take_bool, take_bool_alias,
    take_credential_alias, take_duration_alias, take_option, take_optional_flow_alias,
    take_optional_text_alias, take_packet_network, take_raw, take_stream_transport_alias,
    take_vless_packet_encoding_alias, take_vmess_cipher_alias,
};

/// Parse physical records while emitting one normalized outcome at a time.
pub(super) fn parse_record_subscription(
    content: &str,
    subscription_id: Option<uuid::Uuid>,
    mut emit: impl FnMut(IndexedOutcome),
) -> anyhow::Result<()> {
    let mut section = None::<String>;
    let has_sections = content
        .lines()
        .map(str::trim)
        .any(|line| section_name(line).is_some());
    for (index, line) in content.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(name) = section_name(line) {
            section = Some(name);
            continue;
        }
        let ordinal = index + 1;
        let mut outcome = if (has_sections && !section.as_deref().is_some_and(is_record_section))
            || line.starts_with("REMARKS=")
            || line.starts_with("STATUS=")
        {
            IndexedOutcome::profile(ordinal, "entries", "subscription profile metadata")
        } else {
            let result = split_fields(line)
                .ok_or("malformed subscription record")
                .and_then(|fields| parse_record(&fields))
                .map_err(|message| (None, message))
                .and_then(|draft| finish_import(draft, subscription_id));
            IndexedOutcome::parsed(ordinal, "entries", result)
        };
        outcome.line = Some(ordinal);
        emit(outcome);
    }
    Ok(())
}

#[cfg(test)]
fn parse_records_subscription(
    content: &str,
    subscription_id: Option<uuid::Uuid>,
) -> anyhow::Result<Vec<Node>> {
    let mut nodes = Vec::new();
    parse_record_subscription(content, subscription_id, |outcome| {
        if let super::IndexedOutcomeKind::Node(node) = outcome.kind {
            nodes.push(node);
        }
    })?;
    anyhow::ensure!(!nodes.is_empty(), "no supported subscription records");
    Ok(nodes)
}

fn section_name(line: &str) -> Option<String> {
    line.strip_prefix('[')
        .and_then(|line| line.strip_suffix(']'))
        .map(|name| name.trim().to_ascii_lowercase())
}

fn is_record_section(name: &str) -> bool {
    matches!(name, "proxy" | "server_local")
}

type RecordResult<T> = Result<T, &'static str>;
#[derive(Clone, Copy, Eq, PartialEq)]
enum Dialect {
    Named,
    QuantumultX,
}

fn parse_record(fields: &[Field]) -> RecordResult<NodeDraft> {
    let (left, right) = record_header(fields.first().ok_or("record header is missing")?)
        .ok_or("record header is malformed")?;
    if let Some(protocol) = canonical_type(right) {
        parse_named(fields, protocol)
    } else if let Some(protocol) = canonical_type(left)
        && parse_endpoint(right).is_some()
    {
        parse_qx(fields, protocol)
    } else {
        Err("record header is unsupported")
    }
}

fn parse_named(fields: &[Field], protocol: NodeProtocol) -> RecordResult<NodeDraft> {
    let (name, _) = record_header(fields.first().ok_or("record header is missing")?)
        .ok_or("record header is malformed")?;
    let server = normalize_host(
        fields
            .get(1)
            .ok_or("record server is missing")?
            .value
            .trim(),
    );
    if server.is_empty() {
        return Err("record server is missing");
    }
    let port = parse_port(fields.get(2).ok_or("record port is missing")?.value.trim())
        .ok_or("record port is invalid")?;
    let (positions, mut options) = positional_options(fields, 3, Dialect::Named, protocol)?;
    options.remove("tag");
    normalize_protocol(
        Dialect::Named,
        protocol,
        name.to_string(),
        server,
        port,
        &positions,
        options,
    )
}

fn parse_qx(fields: &[Field], protocol: NodeProtocol) -> RecordResult<NodeDraft> {
    let (_, endpoint) = record_header(fields.first().ok_or("record header is missing")?)
        .ok_or("record header is malformed")?;
    let (server, port) = parse_endpoint(endpoint).ok_or("record endpoint is invalid")?;
    let (positions, mut options) = positional_options(fields, 1, Dialect::QuantumultX, protocol)?;
    if !positions.is_empty() {
        return Err("Quantumult X record has a positional field");
    }
    let name = options.remove("tag").unwrap_or_default();
    normalize_protocol(
        Dialect::QuantumultX,
        protocol,
        name,
        server,
        port,
        &positions,
        options,
    )
}

fn normalize_protocol(
    dialect: Dialect,
    protocol: NodeProtocol,
    name: String,
    server: String,
    port: u16,
    positions: &[&str],
    mut options: RecordOptions,
) -> RecordResult<NodeDraft> {
    if protocol == NodeProtocol::VLess && options.contains("vless_mode") {
        return Err("VLESS vless_mode was removed");
    }
    consume_record_controls(protocol.as_str(), &mut options)?;
    let mut outbound = OutboundConfig::from_protocol(protocol);
    let mut errors = AdmissionError::default();
    apply_security(&mut outbound, dialect, &mut options, &mut errors)?;
    let positional = |at: usize| {
        (dialect == Dialect::Named)
            .then(|| positions.get(at).map(|v| (*v).to_owned()))
            .flatten()
    };
    match &mut outbound {
        OutboundConfig::Shadowsocks(c) => {
            let keys = if dialect == Dialect::Named {
                ["encrypt-method", "method", "cipher"]
            } else {
                ["method", "cipher", "encrypt-method"]
            };
            let cipher = take_credential_alias(&mut options, &keys)?.or_else(|| positional(0));
            let password =
                take_credential_alias(&mut options, &["password"])?.or_else(|| positional(1));
            c.encryption = Some(required(cipher)?);
            c.password = Some(required(password)?);
            if take_any_active(&mut options, &["plugin", "plugin-opts", "plugin_opts"]) {
                return Err("Shadowsocks plugins are unsupported");
            }
            if let Some(v) = take_raw(&mut options, &["obfs"])
                && !v.trim().is_empty()
                && (dialect == Dialect::Named || !v.eq_ignore_ascii_case("none"))
            {
                return Err("Shadowsocks obfuscation is unsupported");
            }
        }
        OutboundConfig::Socks5(c) => {
            c.username =
                take_credential_alias(&mut options, &["username"])?.or_else(|| positional(0));
            c.password =
                take_credential_alias(&mut options, &["password"])?.or_else(|| positional(1));
            if dialect == Dialect::QuantumultX
                && take_raw(&mut options, &["obfs"]).is_some_and(|v| !v.trim().is_empty())
            {
                return Err("SOCKS5 obfuscation is unsupported");
            }
        }
        OutboundConfig::Vmess(c) => {
            let id = match dialect {
                Dialect::Named => {
                    take_credential_alias(&mut options, &["username", "uuid", "password"])?
                        .or_else(|| {
                            positions
                                .iter()
                                .find(|v| looks_like_uuid(v))
                                .map(|v| (*v).to_owned())
                        })
                        .or_else(|| positional(1))
                }
                Dialect::QuantumultX => {
                    take_credential_alias(&mut options, &["password", "uuid", "username"])?
                }
            };
            c.uuid = Some(required(id)?);
            let cipher = match dialect {
                Dialect::Named => {
                    take_vmess_cipher_alias(&mut options, &["method", "encryption", "cipher"])?
                        .or_else(|| {
                            positions
                                .first()
                                .filter(|v| !looks_like_uuid(v))
                                .map(|v| (*v).to_owned())
                        })
                }
                Dialect::QuantumultX => {
                    take_vmess_cipher_alias(&mut options, &["method", "cipher"])?
                }
            };
            c.encryption = errors
                .field(At::Credential, vmess_cipher(cipher.as_deref()))
                .flatten()
                .map(str::to_owned);
            if dialect == Dialect::Named {
                apply_transport(&mut c.transport, &mut options, positions)?;
            }
        }
        OutboundConfig::Trojan(c) => {
            c.password = Some(required(
                take_credential_alias(&mut options, &["password"])?.or_else(|| positional(0)),
            )?);
            if dialect == Dialect::Named {
                apply_transport(&mut c.transport, &mut options, positions)?;
            }
        }
        OutboundConfig::Vless(c) => {
            let keys = if dialect == Dialect::Named {
                ["uuid", "password"]
            } else {
                ["password", "uuid"]
            };
            c.uuid = Some(required(
                take_credential_alias(&mut options, &keys)?.or_else(|| positional(0)),
            )?);
            if dialect == Dialect::QuantumultX {
                c.encryption = nonblank(take_credential_alias(
                    &mut options,
                    &["method", "encryption"],
                )?);
            }
            c.flow = take_optional_flow_alias(&mut options, dialect)?;
            if dialect == Dialect::Named {
                apply_transport(&mut c.transport, &mut options, positions)?;
            }
            for key in ["packet-addr", "packet_addr", "packetaddr"] {
                if let Some(v) = options.remove(key)
                    && parse_bool(&v).ok_or("record boolean option is invalid")?
                {
                    return Err("VLESS packet-addr is unsupported");
                }
            }
            c.udp_encoding = match take_vless_packet_encoding_alias(&mut options)? {
                Some("xudp") => VlessUdpEncoding::Xudp,
                Some(_) => VlessUdpEncoding::Native,
                None => VlessUdpEncoding::Auto,
            };
        }
        OutboundConfig::Hysteria2(c) => {
            c.auth = take_credential_alias(&mut options, &["password", "auth"])?
                .or_else(|| positional(0));
            c.up_mbps = nonblank(take_option(
                &mut options,
                &["upload-bandwidth", "up-mbps", "upmbps"],
            ))
            .and_then(|s| errors.field(At::Window, scalars::rate_text(&s)));
            c.down_mbps = nonblank(take_option(
                &mut options,
                &["download-bandwidth", "down-mbps", "downmbps"],
            ))
            .and_then(|s| errors.field(At::Window, scalars::rate_text(&s)));
            c.port_hopping = nonblank(take_option(
                &mut options,
                &["mport", "port-hopping", "port_hopping"],
            ))
            .and_then(|s| errors.field(At::Window, scalars::checked_hopping_text(s)))
            .flatten();
            c.hop_interval = take_duration_alias(&mut options)?;
            if let Some(obfs) = take_option(&mut options, &["obfs"])
                && !obfs.eq_ignore_ascii_case("none")
            {
                if !obfs.eq_ignore_ascii_case("salamander") {
                    return Err("Hysteria obfuscation is unsupported");
                }
                c.obfs = nonblank(take_option(&mut options, &["obfs-password"]));
                if c.obfs.is_none() {
                    errors.reject(At::Credential, "Hysteria2 salamander password is missing");
                }
            }
        }
        OutboundConfig::Tuic(c) => {
            let id = take_credential_alias(&mut options, &["uuid", "username"])?
                .or_else(|| positional(0));
            c.password =
                take_credential_alias(&mut options, &["password"])?.or_else(|| positional(1));
            c.uuid = Some(required(id)?);
        }
        OutboundConfig::Juicity(c) => {
            let id = take_credential_alias(&mut options, &["uuid", "username"])?
                .or_else(|| positional(0));
            let pw = take_credential_alias(&mut options, &["password"])?.or_else(|| positional(1));
            c.uuid = Some(required(id)?);
            c.password = Some(required(pw)?);
        }
        OutboundConfig::AnyTls(c) => {
            c.password = Some(required(
                take_credential_alias(&mut options, &["password"])?.or_else(|| positional(0)),
            )?);
            c.network = take_packet_network(&mut options)?;
        }
        OutboundConfig::Direct
        | OutboundConfig::Block
        | OutboundConfig::Chain(_)
        | OutboundConfig::WireGuard(_) => return Err("record protocol is unsupported"),
    }
    if protocol.capabilities().quic {
        let congestion = nonblank(take_option(
            &mut options,
            &["congestion-control", "congestion"],
        ));
        if let OutboundConfig::Tuic(c) = &mut outbound {
            c.congestion = congestion;
        }
        apply_alpn(
            &mut outbound,
            nonblank(take_option(&mut options, &["alpn"])),
            &mut errors,
        );
        let mtu = nonblank(take_option(&mut options, &["mtu"])).and_then(|s| {
            errors.field(
                At::Mtu,
                s.trim()
                    .parse()
                    .map_err(|_| "field must be a non-negative integer")
                    .and_then(scalars::quic_mtu),
            )
        });
        let quic = outbound.quic_mut().expect("QUIC-capable protocol");
        quic.mtu = mtu;
        quic.disable_mtu_discovery =
            take_bool_alias(&mut options, QUIC_DISABLE_MTU_KEYS)?.unwrap_or(false);
    }
    let udp = take_bool_alias(&mut options, &["udp", "udp-relay"])?;
    if options.values().any(|v| !is_disabled_wire_value(v)) {
        return Err("record has an unsupported active option");
    }
    let network = |b| if b { "tcp,udp" } else { "tcp" }.to_owned();
    match &mut outbound {
        OutboundConfig::Trojan(c) => c.network = udp.map(network),
        OutboundConfig::Vmess(c) => c.network = udp.filter(|v| !*v).map(network),
        OutboundConfig::Vless(c) => {
            let enc = (c.udp_encoding != VlessUdpEncoding::Auto).then_some(c.udp_encoding);
            let (encoding, mux, allowed) = vless_packet_options(udp, enc, None, None, false)?;
            c.udp_encoding = encoding;
            c.multiplex = mux;
            c.network = (!allowed).then(|| "tcp".into());
        }
        OutboundConfig::AnyTls(c) => {
            let claim = c
                .network
                .as_deref()
                .map(packet_network)
                .transpose()?
                .flatten();
            if claim.zip(udp).is_some_and(|(a, b)| a != b) {
                errors.reject(At::Network, "AnyTLS network conflicts with udp");
            }
            if c.network.is_none() {
                c.network = udp.map(network);
            }
        }
        _ if udp == Some(false) => {
            errors.reject(At::Udp, "UDP restriction is unsupported for this protocol")
        }
        _ => {}
    }
    errors.finish()?;
    Ok(physical_draft(name, server, port, outbound))
}

fn nonblank(value: Option<String>) -> Option<String> {
    value.filter(|v| !v.trim().is_empty())
}

fn required(value: Option<String>) -> RecordResult<String> {
    nonblank(value).ok_or("required record credential is missing")
}

fn apply_alpn(out: &mut OutboundConfig, value: Option<String>, errors: &mut AdmissionError) {
    let Some(value) = value else { return };
    match out {
        OutboundConfig::Tuic(c) => c.alpn = Some(value),
        OutboundConfig::Hysteria2(_) | OutboundConfig::Juicity(_) => {
            if !value.split(',').all(|s| s.trim() == "h3") {
                errors.reject(At::Alpn, "unsupported fixed QUIC ALPN");
            }
        }
        _ => match out.tls_mut() {
            Some(tls) => tls.alpn = value.split(',').map(|s| s.trim().to_owned()).collect(),
            None => errors.reject(
                At::TlsSupport,
                "TLS settings are unsupported for this protocol",
            ),
        },
    }
}

fn record_header(field: &Field) -> Option<(&str, &str)> {
    let delimiter = field.unquoted_equals?;
    let (left, right) = field.value.split_at(delimiter);
    Some((left.trim(), right.get(1..)?.trim()))
}

fn consume_record_controls(protocol: &str, options: &mut RecordOptions) -> RecordResult<()> {
    for key in options.keys() {
        let claim = key.strip_suffix("-opts").unwrap_or(key);
        if honk_config::options::vocab::xhttp_stream_transport(claim) == Ok("xhttp") {
            stream_transport(claim)?;
        }
    }
    if take_any_active(
        options,
        &[
            "proxy",
            "underlying-proxy",
            "underlying_proxy",
            "dialer-proxy",
            "dialer_proxy",
            "chain",
            "chained",
            "proxy-policy",
            "proxy_policy",
        ],
    ) {
        return Err("record chaining is unsupported");
    }
    if let Some(value) = take_raw(options, &["mux"]) {
        let enabled = parse_bool(&value).unwrap_or_else(|| !value.eq_ignore_ascii_case("none"));
        if enabled {
            return Err("record multiplexing is unsupported");
        }
    }
    if let Some(enabled) = take_bool(options, &["aead"])?
        && ((protocol == "vmess" && !enabled) || (protocol != "vmess" && enabled))
    {
        return Err("record AEAD mode is unsupported");
    }
    if take_any_matching(options, &["udp-over-tcp", "udp_over_tcp"], |value| {
        !is_disabled_wire_value(value)
    }) {
        return Err("record UDP-over-TCP mode is unsupported");
    }
    if take_any_active(options, &["ssr-protocol", "ssr-protocol-param"]) {
        return Err("record SSR mode is unsupported");
    }
    Ok(())
}

fn is_disabled_wire_value(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "" | "0" | "false" | "no" | "none" | "off"
    )
}

fn positional_options(
    fields: &[Field],
    start: usize,
    dialect: Dialect,
    protocol: NodeProtocol,
) -> RecordResult<(Vec<&str>, RecordOptions)> {
    let mut positions = Vec::new();
    let mut options = RecordOptions::default();
    for field in fields.iter().skip(start) {
        if field.value.trim().is_empty() {
            continue;
        }
        // An empty disablePathMTUDiscovery= assignment looks like padded base64.
        if protocol.capabilities().quic
            && !field.quoted
            && let Some((name, value)) = record_header(field)
            && let Some(&key) = QUIC_DISABLE_MTU_KEYS
                .iter()
                .find(|key| name.eq_ignore_ascii_case(key))
        {
            options.insert(key.to_owned(), value.to_owned());
            continue;
        }
        // VLESS credentials are UUIDs; the base64 heuristic swallows empty options.
        if field.quoted
            || (dialect == Dialect::Named
                && protocol != NodeProtocol::VLess
                && looks_like_base64_credential(&field.value))
        {
            positions.push(if field.quoted {
                field.value.as_str()
            } else {
                field.value.trim()
            });
            continue;
        }
        let Some((key, value)) = field.value.split_once('=') else {
            positions.push(field.value.trim());
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        if key.is_empty() {
            return Err("record option key is empty");
        }
        if is_harmless_metadata(&key) {
            continue;
        }
        let value = if field.quoted_value {
            value.to_string()
        } else {
            value.trim().to_string()
        };
        options.insert(key, value);
    }
    Ok((positions, options))
}

fn looks_like_base64_credential(value: &str) -> bool {
    let value = value.trim();
    let body = value.trim_end_matches('=');
    let padding = value.len() - body.len();
    (1..=2).contains(&padding)
        && value.len().is_multiple_of(4)
        && !body.is_empty()
        && body
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'-' | b'_'))
}

fn is_harmless_metadata(key: &str) -> bool {
    matches!(
        key,
        "fast-open"
            | "img-url"
            | "img_url"
            | "server-check-url"
            | "server_check_url"
            | "test-url"
            | "test_url"
            | "tfo"
            | "tls13"
    ) || key.ends_with("-note")
        || key.ends_with("_note")
        || key.ends_with("-remark")
        || key.ends_with("_remark")
}

fn apply_transport(
    stream: &mut StreamTransportOptions,
    options: &mut RecordOptions,
    positions: &[&str],
) -> RecordResult<()> {
    let declared =
        take_stream_transport_alias(options, &["transport", "network"])?.filter(|v| !v.is_empty());
    let ws = take_bool(options, &["ws"])?;
    let transport = declared.or((ws == Some(true)).then_some("ws")).or_else(|| {
        positions.iter().copied().find(|v| {
            honk_config::options::vocab::xhttp_stream_transport(v).is_ok()
                || matches!(*v, "h2" | "httpupgrade")
        })
    });
    let Some(kind) = transport else { return Ok(()) };
    let normalized = stream_transport(kind)?;
    if stream.transport != normalized {
        normalized.clone_into(&mut stream.transport);
    }
    match normalized {
        "ws" => {
            stream.ws_path = nonblank(take_option(options, &["ws-path", "path", "obfs-uri"]));
            stream.ws_host = nonblank(take_option(options, &["ws-host", "host", "obfs-host"]));
            if let Some(headers) = take_option(options, &["ws-headers"]) {
                let (_, v) = headers
                    .split_once(':')
                    .filter(|(k, _)| k.trim().eq_ignore_ascii_case("host"))
                    .ok_or("record websocket headers are unsupported")?;
                stream.ws_host = nonblank(Some(v.trim().to_owned()));
            }
        }
        "grpc" => {
            stream.grpc_service = nonblank(take_option(
                options,
                &["grpc-service-name", "grpc-service", "service-name"],
            ))
        }
        _ => {}
    }
    Ok(())
}

fn apply_security(
    out: &mut OutboundConfig,
    dialect: Dialect,
    options: &mut RecordOptions,
    errors: &mut AdmissionError,
) -> RecordResult<()> {
    let protocol = out.protocol();
    let capable = protocol.capabilities().tls;
    let mut obfs_tls = None;
    let mut obfs_sni = None;
    if let Some(stream) = out.transport_mut()
        && let Some(obfs) = take_option(options, &["obfs"])
    {
        match (dialect, obfs.to_ascii_lowercase().as_str()) {
            (_, "none" | "tcp") => {}
            (Dialect::Named, _) => return Err("record obfuscation is unsupported"),
            (Dialect::QuantumultX, kind @ ("ws" | "wss")) => {
                "ws".clone_into(&mut stream.transport);
                obfs_tls = Some(kind == "wss");
                stream.ws_path = nonblank(take_option(options, &["obfs-uri", "path"]));
                stream.ws_host = nonblank(take_option(options, &["obfs-host", "host"]));
                if kind == "wss" {
                    obfs_sni = stream.ws_host.clone();
                }
            }
            (Dialect::QuantumultX, "over-tls") => {
                obfs_tls = Some(true);
                obfs_sni = take_option(options, &["obfs-host", "host"]);
            }
            (Dialect::QuantumultX, _) => return Err("Quantumult X obfuscation is unsupported"),
        }
    }
    let tls = take_bool(options, &["tls"])?;
    let over = take_bool(options, &["over-tls"])?;
    if tls.zip(over).is_some_and(|(a, b)| a != b) {
        return Err("record TLS aliases conflict");
    }
    let security = take_option(options, &["security"]).map(|v| v.to_ascii_lowercase());
    let mut enabled = match security.as_deref() {
        None => over.or(tls).or(obfs_tls),
        Some("none") => Some(false),
        Some("tls" | "reality") => Some(true),
        Some(_) => return Err("record security mode is unsupported"),
    };
    let (pk, sid, spider) = match dialect {
        Dialect::Named => (
            take_option(options, &["public-key", "reality-public-key"]),
            take_option(options, &["short-id", "reality-short-id"]),
            take_option(options, &["spider-x", "spx"]),
        ),
        Dialect::QuantumultX => (
            take_option(options, &["reality-base64-pubkey", "reality-public-key"]),
            take_option(options, &["reality-hex-shortid", "reality-short-id"]),
            None,
        ),
    };
    let fields = pk.is_some() || sid.is_some() || spider.is_some();
    let reality = fields || security.as_deref() == Some("reality");
    if reality && !matches!(protocol, NodeProtocol::VLess | NodeProtocol::Trojan) {
        return Err("REALITY is unsupported for this record protocol");
    }
    if fields && security.as_deref() == Some("none") {
        return Err("REALITY conflicts with security=none");
    }
    if reality && [tls, over, obfs_tls].contains(&Some(false)) {
        return Err("REALITY conflicts with disabled TLS");
    }
    if reality {
        let pk = pk.ok_or("REALITY public key is missing")?;
        let cfg = out.tls_mut().expect("REALITY protocol");
        if pk.trim().is_empty() {
            errors.reject(At::Reality, "REALITY public key is missing");
        }
        cfg.reality_public_key = Some(pk);
        cfg.reality_short_id = sid;
        cfg.reality_spider_x = Some(nonblank(spider).unwrap_or_else(|| "/".into()));
        enabled = Some(true);
    }
    let explicit_skip =
        take_bool_alias(options, &["skip-cert-verify", "allow-insecure", "insecure"])?;
    let verify = take_bool_alias(options, &["tls-verification"])?;
    if verify == Some(true) && !capable {
        return Err("TLS verification is unsupported for this protocol");
    }
    let skip = if capable {
        match (verify.map(|v| !v), explicit_skip) {
            (Some(a), Some(b)) if a != b => return Err("record TLS verification aliases conflict"),
            (a, b) => a.or(b),
        }
    } else {
        explicit_skip
    };
    let qx_cert = take_option(options, &["tls-cert-sha256"]);
    let qx_key = take_option(options, &["tls-pubkey-sha256"]);
    if (qx_cert.is_some() || qx_key.is_some())
        && !(dialect == Dialect::QuantumultX && verify == Some(false))
    {
        return Err("Quantumult X certificate pins are unsupported");
    }
    let pin = take_option(options, &["server-cert-fingerprint-sha256"]);
    if pin.is_some() && dialect != Dialect::Named {
        return Err("certificate fingerprint is unsupported for this dialect");
    }
    if take_any_active(options, &["client-cert", "server-cert-verify-name"])
        || take_any_active(
            options,
            &[
                "shadow-tls-password",
                "shadow-tls-sni",
                "shadow-tls-version",
            ],
        )
    {
        return Err("record requires unsupported TLS behavior");
    }
    let sni = take_optional_text_alias(
        options,
        &["servername", "server-name", "sni", "tls-name", "tls-host"],
    )?
    .or(obfs_sni);
    if sni
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case("off"))
    {
        return Err("disabling SNI is unsupported");
    }
    if let Some(cfg) = out.tls_mut() {
        cfg.enabled = enabled.unwrap_or_else(|| requires_tls(protocol));
        cfg.sni = nonblank(sni);
        cfg.skip_cert_verify = skip.unwrap_or(false);
        cfg.pin_sha256 = pin;
        if requires_tls(protocol) && !cfg.enabled {
            errors.reject(At::MandatoryTls, "this imported protocol requires TLS");
        }
    } else if enabled == Some(true)
        || skip == Some(true)
        || pin.is_some()
        || nonblank(sni).is_some()
    {
        errors.reject(
            At::TlsSupport,
            "TLS settings are unsupported for this protocol",
        );
    }
    if dialect == Dialect::Named {
        apply_alpn(out, nonblank(take_option(options, &["alpn"])), errors);
    }
    if take_option(options, &["tls-alpn"]).is_some()
        && !(dialect == Dialect::QuantumultX && reality)
    {
        return Err("custom TLS ALPN is unsupported");
    }
    if take_bool(options, &["tls-no-session-ticket"])? == Some(true)
        && !(dialect == Dialect::QuantumultX && reality)
    {
        return Err("disabling TLS session tickets is unsupported");
    }
    if take_bool(options, &["tls-no-session-reuse"])? == Some(true) {
        return Err("disabling TLS session reuse is unsupported");
    }
    Ok(())
}

fn canonical_type(value: &str) -> Option<NodeProtocol> {
    match value.trim().to_ascii_lowercase().as_str() {
        "ss" | "shadowsocks" => Some(NodeProtocol::SS),
        "socks5" | "socks" => Some(NodeProtocol::Socks5),
        "trojan" => Some(NodeProtocol::Trojan),
        "vmess" => Some(NodeProtocol::VMess),
        "vless" => Some(NodeProtocol::VLess),
        "hysteria2" | "hy2" => Some(NodeProtocol::Hysteria2),
        "tuic" => Some(NodeProtocol::Tuic),
        "juicity" => Some(NodeProtocol::Juicity),
        "anytls" => Some(NodeProtocol::AnyTLS),
        _ => None,
    }
}

fn parse_endpoint(value: &str) -> Option<(String, u16)> {
    let value = value.trim();
    if let Some(rest) = value.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        return Some((host.to_string(), parse_port(port)?));
    }
    let (host, port) = value.rsplit_once(':')?;
    if host.contains(':') {
        return None;
    }
    Some((normalize_host(host), parse_port(port)?))
}

fn parse_port(value: &str) -> Option<u16> {
    let port = value.trim().parse::<u16>().ok()?;
    (port > 0).then_some(port)
}

fn normalize_host(value: &str) -> String {
    value
        .trim()
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(value.trim())
        .to_string()
}

fn parse_bool(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn looks_like_uuid(value: &str) -> bool {
    value.len() >= 16 && value.bytes().filter(|byte| *byte == b'-').count() >= 2
}

#[cfg(test)]
mod tests;
