//! Read sing-box source fields directly into the corresponding outbound variant.

use honk_config::node::{
    NodeDraft, OutboundConfig, StreamTransportOptions, VlessMultiplex, VlessUdpEncoding,
    WireGuardConfig, parse_wireguard_addresses, parse_wireguard_allowed_ips,
};
use honk_config::options::{
    OptionReader,
    vocab::{coalesce_equal, optional_flow, packet_network, stream_transport, vmess_cipher},
};
use honk_config::types::NodeProtocol;
use serde_yaml::{Mapping, Value};

use super::{EntryIssue, NodeResult, take_optional_credential, take_optional_string, take_text};
use crate::subscription::clash::{
    fields,
    options::{h2_settings, vless_packet_options},
    wireguard,
};
use crate::subscription::{AdmissionError, AdmissionField as At, physical_draft, requires_tls};

mod ech;

pub(super) fn normalize(value: Value) -> NodeResult {
    let Value::Mapping(mut s) = value else {
        return Err("sing-box outbound must be an object".into());
    };
    let Some(Value::String(kind)) = s.remove("type") else {
        return Err("sing-box outbound type is missing or invalid".into());
    };
    let protocol = match kind.as_str() {
        "shadowsocks" | "ss" => NodeProtocol::SS,
        "socks" | "socks5" => NodeProtocol::Socks5,
        "vmess" => NodeProtocol::VMess,
        "vless" => NodeProtocol::VLess,
        "trojan" => NodeProtocol::Trojan,
        "hysteria2" | "hy2" => NodeProtocol::Hysteria2,
        "tuic" => NodeProtocol::Tuic,
        "juicity" => NodeProtocol::Juicity,
        "anytls" => NodeProtocol::AnyTLS,
        "wireguard" => NodeProtocol::WireGuard,
        "selector" | "urltest" | "direct" | "block" | "dns" => {
            return Err(EntryIssue::Profile("sing-box non-proxy profile outbound"));
        }
        _ => {
            return Err(EntryIssue::Unsupported(
                "sing-box outbound type is unsupported",
            ));
        }
    };
    if protocol == NodeProtocol::VLess && s.contains_key("vless_mode") {
        return Err("VLESS vless_mode was removed".into());
    }
    reject_active_key(&mut s, "detour", "sing-box detour chaining is unsupported")?;
    let name = take_text(&mut s, "tag")?.unwrap_or_default();
    let server = take_text(&mut s, "server")?;
    let ports = if protocol == NodeProtocol::Hysteria2 {
        server_ports(&mut s)?
    } else {
        None
    };
    let port = match s.remove("server_port") {
        None | Some(Value::Null) => ports.as_ref().map(|(p, _)| *p),
        Some(v) => Some(
            v.as_u64()
                .and_then(|p| u16::try_from(p).ok())
                .filter(|p| *p != 0)
                .ok_or("sing-box outbound port must be an integer")?,
        ),
    };
    if protocol == NodeProtocol::WireGuard {
        return wireguard_draft(s, name, server, port);
    }
    let mut errors = AdmissionError::default();
    let mut out = OutboundConfig::from_protocol(protocol);
    match &mut out {
        OutboundConfig::Shadowsocks(c) => {
            c.encryption = take_text(&mut s, "method")?;
            let plugin = take_text(&mut s, "plugin")?;
            let opts = take_text(&mut s, "plugin_opts")?;
            c.password = take_optional_credential(&mut s, "password")?;
            reject_packet_network(&mut s)?;
            reject_enabled(
                &mut s,
                "udp_over_tcp",
                "sing-box Shadowsocks UoT is unsupported",
            )?;
            reject_enabled(
                &mut s,
                "multiplex",
                "sing-box Shadowsocks multiplex is unsupported",
            )?;
            if plugin.is_some() || opts.is_some() {
                errors.reject(At::Plugin, "proxy plugins are unsupported");
            }
        }
        OutboundConfig::Socks5(c) => {
            if s.remove("version")
                .is_some_and(|v| !matches!(&v,Value::String(s) if s=="5") && v.as_u64() != Some(5))
            {
                return Err("only SOCKS5 sing-box outbounds are supported".into());
            }
            c.username = take_optional_credential(&mut s, "username")?;
            c.password = take_optional_credential(&mut s, "password")?;
            reject_packet_network(&mut s)?;
            reject_enabled(&mut s, "udp_over_tcp", "sing-box SOCKS UoT is unsupported")?;
        }
        OutboundConfig::Vmess(c) => {
            c.uuid = take_optional_credential(&mut s, "uuid")?;
            c.encryption = vmess_cipher(take_optional_string(&mut s, "security")?.as_deref())?
                .map(str::to_owned);
            if s.remove("alter_id")
                .is_some_and(|v| !matches!(v, Value::Null) && v.as_u64() != Some(0))
            {
                return Err("legacy sing-box VMess alter IDs are unsupported".into());
            }
            for (key, why) in [
                (
                    "global_padding",
                    "sing-box VMess global padding is unsupported",
                ),
                (
                    "authenticated_length",
                    "sing-box VMess authenticated length is unsupported",
                ),
                (
                    "packet_encoding",
                    "sing-box VMess packet encoding is unsupported",
                ),
            ] {
                reject_active_key(&mut s, key, why)?;
            }
            c.network = (read_network(&mut s)? == Some(false)).then(|| "tcp".into());
            reject_enabled(
                &mut s,
                "multiplex",
                "sing-box VMess multiplex is unsupported",
            )?;
            c.udp_over_tcp = read_uot(&mut s, NodeProtocol::VMess)?;
        }
        OutboundConfig::Vless(c) => {
            c.uuid = take_optional_credential(&mut s, "uuid")?;
            let flow = take_text(&mut s, "flow")?;
            c.flow = errors
                .field(
                    At::Credential,
                    optional_flow(flow.as_deref()).map_err(|_| "VLESS flow is unsupported"),
                )
                .flatten()
                .map(str::to_owned);
            let udp = read_network(&mut s)?;
            let encoding = s.remove("packet_encoding");
            let mux = read_mux(&mut s)?;
            let uot = read_uot(&mut s, NodeProtocol::VLess)?;
            let encoding = match encoding {
                None | Some(Value::Null) => Some(VlessUdpEncoding::Xudp),
                Some(Value::String(v)) => Some(match v.as_str() {
                    "" => VlessUdpEncoding::Native,
                    "xudp" => VlessUdpEncoding::Xudp,
                    _ => return Err("unsupported sing-box VLESS packet encoding".into()),
                }),
                Some(_) => return Err("sing-box VLESS packet encoding must be a string".into()),
            };
            let encoding = encoding.filter(|_| mux.is_none() && !uot);
            let mux = mux.and_then(|setting| errors.field(At::Packet, setting));
            if let Some((enc, mux, enabled)) = errors.field(
                At::Packet,
                vless_packet_options(udp, encoding, mux, None, uot),
            ) {
                c.udp_encoding = enc;
                c.multiplex = mux;
                c.network = (!enabled).then(|| "tcp".into());
            }
        }
        OutboundConfig::Trojan(c) => {
            c.password = take_optional_credential(&mut s, "password")?;
            c.network = read_network(&mut s)?.map(|v| if v { "tcp,udp" } else { "tcp" }.into());
            reject_enabled(
                &mut s,
                "multiplex",
                "sing-box Trojan multiplex is unsupported",
            )?;
            reject_enabled(&mut s, "udp_over_tcp", "sing-box Trojan UoT is unsupported")?;
        }
        OutboundConfig::Hysteria2(c) => {
            c.auth = take_optional_credential(&mut s, "password")?;
            reject_packet_network(&mut s)?;
            reject_active_key(
                &mut s,
                "realm",
                "sing-box Hysteria2 realm routing is unsupported",
            )?;
            reject_active_key(
                &mut s,
                "hop_interval_max",
                "sing-box randomized Hysteria2 hop intervals are unsupported",
            )?;
            c.up_mbps = s
                .remove("up_mbps")
                .filter(active)
                .and_then(|v| errors.field(At::Window, fields::rate_mbps(&v)))
                .flatten();
            c.down_mbps = s
                .remove("down_mbps")
                .filter(active)
                .and_then(|v| errors.field(At::Window, fields::rate_mbps(&v)))
                .flatten();
            c.port_hopping = ports
                .and_then(|(_, list)| errors.field(At::Window, fields::checked_hopping_text(list)))
                .flatten();
            c.hop_interval = s
                .remove("hop_interval")
                .filter(|v| !matches!(v, Value::Null))
                .and_then(|v| errors.field(At::Window, fields::duration_secs(&v)));
            c.obfs = read_obfs(&mut s)?;
        }
        OutboundConfig::Tuic(c) => {
            reject_active_key(&mut s, "token", "legacy TUIC tokens are unsupported")?;
            c.uuid = take_optional_credential(&mut s, "uuid")?;
            c.password = take_optional_credential(&mut s, "password")?;
            if s.remove("udp_relay_mode")
                .is_some_and(|v| !matches!(&v,Value::String(s) if matches!(s.as_str(),""|"native")))
            {
                return Err("unsupported sing-box TUIC UDP relay mode".into());
            }
            reject_active_key(
                &mut s,
                "udp_over_stream",
                "forced sing-box TUIC UDP-over-stream is unsupported",
            )?;
            reject_packet_network(&mut s)?;
            if let Some(cc) = take_optional_string(&mut s, "congestion_control")? {
                if !matches!(cc.as_str(), "" | "cubic" | "new_reno" | "bbr") {
                    return Err("unsupported sing-box TUIC congestion control".into());
                }
                c.congestion = (!cc.is_empty()).then_some(cc);
            }
        }
        OutboundConfig::Juicity(c) => {
            c.uuid = take_optional_credential(&mut s, "uuid")?;
            c.password = take_optional_credential(&mut s, "password")?;
            reject_packet_network(&mut s)?;
        }
        OutboundConfig::AnyTls(c) => {
            c.password = take_optional_credential(&mut s, "password")?;
            if let Some(v) = s.remove("network").filter(|v| !matches!(v, Value::Null)) {
                let Value::String(v) = v else {
                    return Err("sing-box packet network must be a string".into());
                };
                c.network = packet_network(&v)?.map(|_| v);
            }
            c.min_idle_session = s.remove("min_idle_session").filter(active).and_then(|v| {
                errors.field(
                    At::Credential,
                    fields::u64_value(&v).and_then(|n| {
                        usize::try_from(n).map_err(|_| "AnyTLS session count is too large")
                    }),
                )
            });
            c.idle_session_check_interval = s
                .remove("idle_session_check_interval")
                .filter(|v| !matches!(v, Value::Null))
                .and_then(|v| errors.field(At::Credential, fields::duration_secs(&v)));
            c.idle_session_timeout = s
                .remove("idle_session_timeout")
                .filter(|v| !matches!(v, Value::Null))
                .and_then(|v| errors.field(At::Credential, fields::duration_secs(&v)));
            reject_active_key(
                &mut s,
                "client_metadata",
                "sing-box AnyTLS client metadata is unsupported",
            )?;
            reject_enabled(
                &mut s,
                "multiplex",
                "sing-box AnyTLS multiplex settings are unsupported",
            )?;
        }
        OutboundConfig::WireGuard(_)
        | OutboundConfig::Direct
        | OutboundConfig::Block
        | OutboundConfig::Chain(_) => unreachable!(),
    }
    if let Some(transport) = out.transport_mut() {
        read_transport(&mut s, transport, &mut errors)?;
    }
    if protocol.capabilities().quic {
        read_quic(&mut s, &mut out, &mut errors)?;
    }
    if protocol.capabilities().tls {
        read_tls(&mut s, &mut out, &mut errors)?;
    } else if s
        .get("tls")
        .and_then(|tls| tls.get("ech"))
        .is_some_and(ech::active)
    {
        return Err("sing-box ECH requires a TLS-capable protocol".into());
    }
    if server.is_none() {
        errors.reject(At::Server, "proxy server is missing");
    }
    if port.is_none() {
        errors.reject(At::Port, "proxy port is invalid");
    }
    errors.finish().map_err(EntryIssue::Admission)?;
    Ok(physical_draft(
        name,
        server.expect("checked endpoint"),
        port.expect("checked endpoint"),
        out,
    ))
}

fn read_network(s: &mut Mapping) -> Result<Option<bool>, &'static str> {
    match s.remove("network") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(v)) => packet_network(&v),
        Some(_) => Err("sing-box packet network must be a string"),
    }
}

fn reject_packet_network(s: &mut Mapping) -> Result<(), &'static str> {
    match s.remove("network") {
        None => Ok(()),
        Some(Value::String(v)) if v.is_empty() => Ok(()),
        _ => Err("sing-box packet network restriction is unsupported for this protocol"),
    }
}

fn read_mux(s: &mut Mapping) -> Result<Option<Result<VlessMultiplex, &'static str>>, &'static str> {
    let Some(v) = s.remove("multiplex").filter(|v| !matches!(v, Value::Null)) else {
        return Ok(None);
    };
    let Value::Mapping(mut opts) = v else {
        return Err("sing-box VLESS multiplex settings must be an object");
    };
    if !take_bool(&mut opts, "enabled")?.unwrap_or(false) {
        return Ok(None);
    }
    match opts.remove("protocol") {
        None => {}
        Some(Value::String(p)) if matches!(p.as_str(), "" | "h2mux") => {}
        Some(Value::String(_)) => return Err("unsupported sing-box VLESS multiplex protocol"),
        Some(_) => return Err("sing-box VLESS multiplex protocol must be a string"),
    }
    reject_unknown_active(
        &opts,
        &[
            "padding",
            "brutal",
            "max_connections",
            "min_streams",
            "max_streams",
        ],
        "unsupported sing-box VLESS multiplex setting",
    )?;
    Ok(Some(h2_settings(&opts, Some("h2mux"))))
}

fn read_uot(s: &mut Mapping, protocol: NodeProtocol) -> Result<bool, &'static str> {
    match s.remove("udp_over_tcp") {
        None | Some(Value::Null | Value::Bool(false)) => Ok(false),
        Some(Value::Bool(true)) => Ok(true),
        Some(Value::Mapping(mut opts)) => {
            if !take_bool(&mut opts, "enabled")?.unwrap_or(false) {
                return Ok(false);
            }
            if opts
                .remove("version")
                .is_some_and(|v| v.as_u64() != Some(2))
            {
                return Err("only sing-box UoT version 2 is supported");
            }
            if opts
                .values()
                .any(|v| protocol == NodeProtocol::VMess || active(v))
            {
                return Err("unsupported sing-box UoT setting");
            }
            Ok(true)
        }
        Some(_) => Err("sing-box UoT settings must be boolean or an object"),
    }
}

fn read_transport(
    s: &mut Mapping,
    stream: &mut StreamTransportOptions,
    errors: &mut AdmissionError,
) -> Result<(), &'static str> {
    let Some(v) = s.remove("transport").filter(|v| !matches!(v, Value::Null)) else {
        return Ok(());
    };
    let Value::Mapping(mut t) = v else {
        return Err("sing-box transport settings must be an object");
    };
    let kind = match t.remove("type") {
        Some(Value::String(v)) => v,
        Some(_) => return Err("sing-box transport type must be a string"),
        None if !t.values().any(active) => return Ok(()),
        None => return Err("sing-box transport type is missing"),
    };
    match stream_transport(&kind)? {
        "tcp" => {
            reject_active_remainder(&t, "sing-box raw TCP transport has unsupported settings")?
        }
        "ws" => {
            stream.ws_path = take_text(&mut t, "path")?;
            if let Some(v) = t.remove("headers") {
                let Value::Mapping(headers) = v else {
                    return Err("sing-box WebSocket headers must be an object");
                };
                let mut saw_host = false;
                for (key, value) in headers {
                    let key =
                        owned_text(key).ok_or("sing-box WebSocket header names must be strings")?;
                    if key.eq_ignore_ascii_case("host") {
                        if !value.is_string() {
                            return Err("sing-box WebSocket Host header must be a string");
                        }
                        if saw_host {
                            return Err("duplicate sing-box WebSocket Host headers");
                        };
                        saw_host = true;
                        if let Value::String(host) = value {
                            stream.ws_host = (!host.trim().is_empty()).then_some(host);
                        }
                    } else if !value.is_null() {
                        if !value.is_string() {
                            return Err("sing-box WebSocket header values must be strings");
                        };
                        if let Value::String(val) = value {
                            stream.ws_headers.insert(key, val);
                        } else {
                            errors.reject(At::Network, "field must be a scalar");
                        }
                    }
                }
            }
            reject_active_remainder(&t, "unsupported sing-box WebSocket settings")?;
        }
        "grpc" => {
            stream.grpc_service =
                Some(take_optional_string(&mut t, "service_name")?.unwrap_or_default());
            reject_active_remainder(&t, "unsupported sing-box gRPC settings")?;
        }
        _ => unreachable!(),
    }
    if !kind.is_empty() {
        stream.transport = kind;
    }
    Ok(())
}

fn owned_text(value: Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s),
        v => v.as_str().map(str::to_owned),
    }
}

fn read_tls(
    s: &mut Mapping,
    out: &mut OutboundConfig,
    errors: &mut AdmissionError,
) -> Result<(), &'static str> {
    let proto = out.protocol();
    let tls = out.tls_mut().expect("TLS-capable protocol");
    let Some(raw) = s.remove("tls") else {
        tls.enabled = false;
        if requires_tls(proto) {
            errors.reject(At::MandatoryTls, "this imported protocol requires TLS");
        }
        return Ok(());
    };
    let Value::Mapping(mut opts) = raw else {
        return Err("sing-box TLS settings must be an object");
    };
    tls.enabled = take_bool(&mut opts, "enabled")?.unwrap_or(false);
    tls.sni = take_text(&mut opts, "server_name")?;
    tls.skip_cert_verify = take_bool(&mut opts, "insecure")?.unwrap_or(false);
    let reality = opts.remove("reality");
    let alpn = opts.remove("alpn");
    let ech = opts.remove("ech");
    if take_optional_string(&mut opts, "engine")?.is_some_and(|v| !matches!(v.as_str(), "" | "go"))
    {
        return Err("unsupported sing-box TLS engine");
    }
    // uTLS chooses a fingerprint, not peer authentication; honk chooses it process-wide.
    opts.remove("utls");
    if !tls.enabled
        && (tls.sni.is_some()
            || tls.skip_cert_verify
            || reality.as_ref().is_some_and(active)
            || alpn.as_ref().is_some_and(active)
            || ech.as_ref().is_some_and(ech::active))
    {
        return Err("disabled sing-box TLS has active TLS-only settings");
    }
    reject_active_remainder(&opts, "unsupported sing-box TLS settings")?;
    if !tls.enabled && requires_tls(proto) {
        errors.reject(At::MandatoryTls, "this imported protocol requires TLS");
    }
    if let Some(reality) = reality.filter(|v| !matches!(v, Value::Null)) {
        let Value::Mapping(mut r) = reality else {
            return Err("sing-box REALITY settings must be an object");
        };
        if take_bool(&mut r, "enabled")?.unwrap_or(false) {
            tls.reality_public_key = Some(
                take_text(&mut r, "public_key")?.ok_or("sing-box REALITY public key is missing")?,
            );
            tls.reality_short_id = take_optional_string(&mut r, "short_id")?;
            reject_active_remainder(&r, "unsupported sing-box REALITY settings")?;
            if !proto.capabilities().stream {
                errors.reject(At::Reality, "REALITY is unsupported for this protocol");
            }
            if !tls.enabled {
                errors.reject(At::Reality, "REALITY conflicts with tls=false");
            }
            tls.reality_spider_x = Some("/".into());
            tls.enabled = true;
        }
    }
    if let Some(ech) = ech {
        ech::read(ech, tls)?;
    }
    if let Some(alpn) = alpn.filter(|v| !v.is_null()) {
        match &alpn {
            Value::String(_) => {}
            Value::Sequence(v) if v.iter().all(Value::is_string) => {}
            _ => return Err("sing-box TLS ALPN must be a string or string array"),
        }
        if !proto.capabilities().quic {
            tls.alpn = match alpn {
                Value::String(s) => s.split(',').map(|v| v.trim().to_owned()).collect(),
                Value::Sequence(v) => v
                    .into_iter()
                    .map(|v| owned_text(v).expect("validated string"))
                    .collect(),
                _ => unreachable!(),
            };
        } else if let OutboundConfig::Tuic(c) = out {
            c.alpn = match alpn {
                Value::String(v) => Some(v),
                v => errors.field(At::Alpn, fields::list_text(&v)).flatten(),
            };
        } else if active(&alpn) {
            let fixed = |raw: &str| raw.split(',').all(|v| v.trim() == "h3");
            let ok = match alpn {
                Value::String(v) => fixed(&v),
                Value::Sequence(v) => {
                    let mut ok = true;
                    for item in v {
                        if let Value::String(s) = item {
                            ok &= fixed(&s);
                        } else {
                            errors.reject(At::Alpn, "field must be a scalar");
                        }
                    }
                    ok
                }
                _ => unreachable!(),
            };
            if !ok {
                errors.reject(At::Alpn, "unsupported fixed QUIC ALPN");
            }
        }
    }
    Ok(())
}

fn read_obfs(s: &mut Mapping) -> Result<Option<String>, &'static str> {
    let Some(v) = s.remove("obfs").filter(|v| !matches!(v, Value::Null)) else {
        return Ok(None);
    };
    let Value::Mapping(mut opts) = v else {
        return Err("sing-box Hysteria2 obfs settings must be an object");
    };
    let Some(kind) = take_text(&mut opts, "type")? else {
        return if opts.values().any(active) {
            Err("sing-box Hysteria2 obfs type is missing")
        } else {
            Ok(None)
        };
    };
    if kind != "salamander" {
        return Err("unsupported sing-box Hysteria2 obfs type");
    }
    let password =
        take_text(&mut opts, "password")?.ok_or("sing-box Hysteria2 obfs password is missing")?;
    reject_active_remainder(&opts, "unsupported sing-box Hysteria2 obfs settings")?;
    Ok(Some(password))
}

fn server_ports(s: &mut Mapping) -> Result<Option<(u16, String)>, &'static str> {
    let Some(raw) = s
        .remove("server_ports")
        .filter(|v| !matches!(v, Value::Null))
    else {
        return Ok(None);
    };
    let ports = match raw {
        Value::String(v) if v.trim().is_empty() => return Ok(None),
        Value::String(v) => v,
        Value::Sequence(v) if v.is_empty() => return Ok(None),
        Value::Sequence(v) => {
            if !v.iter().all(|s| matches!(s, Value::String(_))) {
                return Err("sing-box Hysteria2 server ports must be strings");
            }
            if v.len() == 1 && v[0].as_str().is_some_and(|s| s.trim().is_empty()) {
                return Ok(None);
            }
            let mut joined = String::new();
            for entry in v {
                let Value::String(part) = entry else {
                    unreachable!()
                };
                if part.trim().is_empty() {
                    return Err("sing-box Hysteria2 server ports must not contain empty entries");
                }
                if !joined.is_empty() {
                    joined.push(',');
                }
                joined.push_str(&part);
            }
            joined
        }
        _ => return Err("sing-box Hysteria2 server ports must be a string array"),
    };
    let mut first = None;
    let mut normalized = String::with_capacity(ports.len());
    for raw in ports.split(',') {
        let part = raw.trim();
        let (a, b) = part.split_once(['-', ':']).unwrap_or((part, part));
        let port = |s: &str| {
            s.trim()
                .parse::<u16>()
                .ok()
                .filter(|p| *p != 0)
                .ok_or("sing-box Hysteria2 server ports are invalid")
        };
        let a = port(a)?;
        if a > port(b)? {
            return Err("sing-box Hysteria2 server ports are invalid");
        }
        first.get_or_insert(a);
        if !normalized.is_empty() {
            normalized.push(',');
        }
        normalized.extend(part.chars().map(|ch| if ch == ':' { '-' } else { ch }));
    }
    Ok(first.map(|port| (port, normalized)))
}

fn read_quic(
    s: &mut Mapping,
    out: &mut OutboundConfig,
    errors: &mut AdmissionError,
) -> Result<(), &'static str> {
    let stream = take_alias(
        s,
        &[
            "initial_stream_receive_window",
            "init_stream_receive_window",
        ],
        "conflicting sing-box QUIC stream window fields",
    )?
    .filter(active);
    let conn = take_alias(
        s,
        &[
            "initial_connection_receive_window",
            "initial_conn_receive_window",
        ],
        "conflicting sing-box QUIC connection window fields",
    )?
    .filter(active);
    let mtu = s.remove("initial_packet_size").filter(active);
    let disabled = take_alias(
        s,
        &["disable_path_mtu_discovery", "disable_mtu_discovery"],
        "conflicting sing-box QUIC MTU discovery fields",
    )?
    .map(|v| match v {
        Value::Bool(b) => Ok(b),
        _ => Err("sing-box QUIC MTU discovery setting must be boolean"),
    })
    .transpose()?
    .unwrap_or(false);
    for key in [
        "stream_receive_window",
        "connection_receive_window",
        "max_concurrent_streams",
    ] {
        reject_active_key(s, key, "unsupported sing-box QUIC flow-control setting")?;
    }
    let mut window =
        |v: Option<Value>| v.and_then(|n| errors.field(At::Window, fields::u64_value(&n)));
    let quic = match out {
        OutboundConfig::Hysteria2(c) => {
            c.init_stream_recv_window = window(stream);
            c.init_conn_recv_window = window(conn);
            &mut c.quic
        }
        OutboundConfig::Tuic(c) => {
            c.init_stream_recv_window = window(stream);
            c.init_conn_recv_window = window(conn);
            &mut c.quic
        }
        OutboundConfig::Juicity(c) => {
            for v in [stream, conn].into_iter().flatten() {
                let result = fields::u64_value(&v).and_then(|n| {
                    if matches!(n, 0 | 8_388_608) {
                        Ok(())
                    } else {
                        Err("Juicity receive-window override is unsupported")
                    }
                });
                errors.field(At::Window, result);
            }
            &mut c.quic
        }
        _ => unreachable!(),
    };
    quic.disable_mtu_discovery = disabled;
    quic.mtu =
        mtu.and_then(|v| errors.field(At::Mtu, fields::u64_value(&v).and_then(fields::quic_mtu)));
    Ok(())
}

fn wireguard_draft(
    mut s: Mapping,
    name: String,
    server: Option<String>,
    port: Option<u16>,
) -> NodeResult {
    for key in [
        "system",
        "system_interface",
        "listen_port",
        "tls",
        "transport",
        "multiplex",
        "udp_over_tcp",
        "amnezia",
    ] {
        reject_active_key(
            &mut s,
            key,
            "sing-box WireGuard system interfaces, listening and wire extensions are unsupported",
        )?;
    }
    let network = read_network(&mut s)?;
    let peer = match s.remove("peers") {
        None => None,
        Some(Value::Null) => {
            return Err("sing-box WireGuard peers must be a single-peer array".into());
        }
        Some(Value::Sequence(mut peers)) => {
            if peers.len() != 1 {
                return Err(wireguard::ONE_PEER.into());
            }
            let Some(Value::Mapping(mut p)) = peers.pop() else {
                return Err("sing-box WireGuard peer must be an object".into());
            };
            let host = coalesce_equal(
                [
                    take_optional_string(&mut p, "address"),
                    take_optional_string(&mut p, "server"),
                ],
                "sing-box WireGuard endpoint aliases must agree",
            )?
            .filter(|v| !v.trim().is_empty());
            let port = OptionReader(["port", "server_port"]).read(
                |k| match p.remove(k) {
                    None | Some(Value::Null) => Ok(None),
                    Some(v) => match v {
                        Value::Number(v) => v.as_u64(),
                        Value::String(v) => v.trim().parse().ok(),
                        _ => None,
                    }
                    .and_then(|v| u16::try_from(v).ok())
                    .filter(|v| *v != 0)
                    .map(Some)
                    .ok_or("sing-box WireGuard peer port must be a nonzero 16-bit integer"),
                },
                "sing-box WireGuard endpoint port aliases must agree",
            )?;
            reject_unknown_active(
                &p,
                &[
                    "public_key",
                    "pre_shared_key",
                    "allowed_ips",
                    "reserved",
                    "persistent_keepalive_interval",
                ],
                "sing-box WireGuard peer wire extensions are unsupported",
            )?;
            Some((p, host, port))
        }
        Some(_) => return Err("sing-box WireGuard peers must be an array".into()),
    };
    let (p, peer_host, peer_port) = peer.map_or((None, None, None), |(p, h, n)| (Some(p), h, n));
    let parse = || -> Result<NodeDraft, &'static str> {
        let peer = p.as_ref();
        let vals = |k: &'static str| {
            s.get(k)
                .into_iter()
                .chain(peer.and_then(|p| p.get(k)))
                .filter(|v| !matches!(v, Value::Null))
        };
        let agree = "WireGuard aliases and peer settings must agree";
        let private_key = s
            .get("private_key")
            .map(wireguard::key)
            .transpose()?
            .flatten();
        let public_key = OptionReader(
            s.get("peer_public_key")
                .into_iter()
                .chain(vals("public_key")),
        )
        .read(wireguard::key, agree)?;
        let preshared_key = OptionReader(vals("pre_shared_key")).read(wireguard::key, agree)?;
        let (local_v4, local_v6) = OptionReader(
            ["local_address", "address"]
                .into_iter()
                .filter_map(|k| s.get(k)),
        )
        .read(
            |v| {
                wireguard::list(v)?
                    .map(|v| parse_wireguard_addresses([v.as_str()]))
                    .transpose()
            },
            agree,
        )?
        .unwrap_or_default();
        let server = coalesce_equal(
            [Ok(server), Ok(peer_host)],
            "WireGuard endpoint claims must agree",
        )?
        .ok_or("WireGuard endpoint server is missing")?;
        let port = coalesce_equal(
            [Ok(port), Ok(peer_port)],
            "WireGuard endpoint port claims must agree",
        )?
        .ok_or("WireGuard endpoint port is invalid")?;
        let keepalive = OptionReader(vals("persistent_keepalive_interval"))
            .read(
                |v| fields::duration_secs(v).map(Some),
                "WireGuard keepalive claims must agree",
            )?
            .map(|n| u16::try_from(n).map_err(|_| "WireGuard keepalive must fit in 16-bit seconds"))
            .transpose()?;
        let mut c = WireGuardConfig {
            private_key,
            public_key,
            preshared_key,
            local_v4,
            local_v6,
            mtu: s
                .get("mtu")
                .filter(|v| !matches!(v, Value::Null))
                .map(fields::u64_value)
                .transpose()?
                .map(|n| u16::try_from(n).map_err(|_| "WireGuard MTU must fit in 16 bits"))
                .transpose()?
                .unwrap_or(1420),
            persistent_keepalive: keepalive,
            reserved: OptionReader(vals("reserved")).read(wireguard::reserved, agree)?,
            network: (network == Some(false)).then(|| "tcp".into()),
            ..Default::default()
        };
        if let Some(allowed) = OptionReader(vals("allowed_ips")).read(
            |v| {
                wireguard::list(v)?
                    .map(|s| parse_wireguard_allowed_ips(&s))
                    .transpose()
            },
            agree,
        )? {
            c.allowed_ips = allowed;
        }
        Ok(physical_draft(
            name,
            server,
            port,
            OutboundConfig::WireGuard(c),
        ))
    };
    parse().map_err(EntryIssue::Admission)
}

fn reject_enabled(
    source: &mut Mapping,
    key: &str,
    error: &'static str,
) -> Result<(), &'static str> {
    let Some(value) = source.remove(key) else {
        return Ok(());
    };
    let enabled = match value {
        Value::Null | Value::Bool(false) => false,
        Value::Bool(true) => true,
        Value::Mapping(mut options) => take_bool(&mut options, "enabled")?.unwrap_or(false),
        _ => return Err("sing-box feature settings must be boolean or an object"),
    };
    if enabled { Err(error) } else { Ok(()) }
}

fn reject_active_key(
    mapping: &mut Mapping,
    key: &str,
    error: &'static str,
) -> Result<(), &'static str> {
    if mapping.remove(key).is_some_and(|value| active(&value)) {
        Err(error)
    } else {
        Ok(())
    }
}

fn reject_active_remainder(mapping: &Mapping, error: &'static str) -> Result<(), &'static str> {
    if mapping.values().any(active) {
        Err(error)
    } else {
        Ok(())
    }
}

fn reject_unknown_active(
    mapping: &Mapping,
    allowed: &[&str],
    error: &'static str,
) -> Result<(), &'static str> {
    if mapping
        .iter()
        .any(|(key, value)| active(value) && key.as_str().is_none_or(|key| !allowed.contains(&key)))
    {
        Err(error)
    } else {
        Ok(())
    }
}

fn active(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(value) => value.as_f64() != Some(0.0),
        Value::String(value) => !value.trim().is_empty(),
        Value::Sequence(value) => !value.is_empty(),
        Value::Mapping(value) => value.values().any(active),
        Value::Tagged(value) => active(&value.value),
    }
}

fn take_bool(mapping: &mut Mapping, key: &str) -> Result<Option<bool>, &'static str> {
    match mapping.remove(key) {
        Some(Value::Bool(value)) => Ok(Some(value)),
        Some(Value::Null) => Ok(None),
        Some(_) => Err("sing-box boolean setting has an invalid type"),
        None => Ok(None),
    }
}

fn take_alias(
    source: &mut Mapping,
    keys: &[&str],
    conflict: &'static str,
) -> Result<Option<Value>, &'static str> {
    let mut value = None;
    for key in keys {
        if let Some(found) = source.remove(*key) {
            if value.is_some() {
                return Err(conflict);
            }
            value = Some(found);
        }
    }
    Ok(value)
}
