use std::{borrow::Cow, fmt::Write, net::Ipv6Addr};

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde_json::{Value, json};

use crate::{ConfigError, node::*, options::vocab::packet_network};

fn unsupported() -> ConfigError {
    ConfigError::Serialization("node cannot be represented by a share link".into())
}

fn required(value: Option<&str>) -> Result<&str, ConfigError> {
    value
        .filter(|value| !value.is_empty())
        .ok_or_else(unsupported)
}

// Userinfo and fragments do not interpret '+' as a space. Escape literal '%' as data, too.
fn component(out: &mut String, text: &str) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 15)]));
        }
    }
}

struct QueryBuf<'a> {
    out: &'a mut String,
    started: bool,
}

impl<'a> QueryBuf<'a> {
    fn new(out: &'a mut String) -> Self {
        Self {
            out,
            started: false,
        }
    }

    fn separator(&mut self) {
        self.out.push(if self.started { '&' } else { '?' });
        self.started = true;
    }

    fn pair(&mut self, key: &str, value: Option<&str>) {
        if let Some(value) = value {
            self.separator();
            self.out.push_str(key);
            self.out.push('=');
            component(self.out, value);
        }
    }

    fn number(&mut self, key: &str, value: Option<impl std::fmt::Display>) {
        if let Some(value) = value {
            self.separator();
            let _ = write!(self.out, "{key}={value}");
        }
    }

    fn list(&mut self, key: &str, values: impl IntoIterator<Item = impl std::fmt::Display>) {
        let raw = values
            .into_iter()
            .map(|value| value.to_string())
            .collect::<Vec<_>>()
            .join(",");
        self.pair(key, Some(&raw));
    }
}

fn authority_host(host: &str) -> Result<Cow<'_, str>, ConfigError> {
    if host.contains(':') {
        let bare = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        bare.parse::<Ipv6Addr>().map_err(|_| unsupported())?;
        return Ok(if bare == host {
            Cow::Owned(format!("[{host}]"))
        } else {
            Cow::Borrowed(host)
        });
    }
    if host.is_empty()
        || host.contains(['/', '?', '#', '@', '\\', '[', ']'])
        || host.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(unsupported());
    }
    Ok(Cow::Borrowed(host))
}

fn userinfo(out: &mut String, user: Option<&str>, pass: Option<&str>) {
    if let Some(user) = user {
        component(out, user);
    }
    if let Some(pass) = pass {
        out.push(':');
        component(out, pass);
    }
    if user.is_some() || pass.is_some() {
        out.push('@');
    }
}

fn range(range: XhttpRange) -> Value {
    if range.min == range.max {
        json!(range.min)
    } else {
        Value::String(format!("{}-{}", range.min, range.max))
    }
}

fn xhttp_extra(x: &XhttpOptions) -> Result<Option<Value>, ConfigError> {
    let defaults = XhttpOptions::default();
    let mut extra = serde_json::Map::new();
    if !x.headers.is_empty() {
        extra.insert("headers".into(), json!(x.headers));
    }
    if x.no_grpc_header {
        extra.insert("noGRPCHeader".into(), Value::Bool(true));
    }
    for (key, value, default) in [
        ("xPaddingBytes", x.x_padding_bytes, defaults.x_padding_bytes),
        (
            "scMaxEachPostBytes",
            x.sc_max_each_post_bytes,
            defaults.sc_max_each_post_bytes,
        ),
        (
            "scMinPostsIntervalMs",
            x.sc_min_posts_interval_ms,
            defaults.sc_min_posts_interval_ms,
        ),
    ] {
        if value != default {
            extra.insert(key.into(), range(value));
        }
    }
    if let Some(d) = &x.download {
        if d.x_padding_bytes != defaults.x_padding_bytes {
            return Err(unsupported());
        }
        extra.insert(
            "downloadSettings".into(),
            json!({
                "address":d.address, "port":d.port, "network":"xhttp", "security":"tls",
                "tlsSettings":{"serverName":d.server_name, "alpn":["h2"]},
                "xhttpSettings":{"host":d.host, "path":d.path}
            }),
        );
    }
    Ok((!extra.is_empty()).then_some(Value::Object(extra)))
}

fn vmess_json(node: &Node, vmess: &VmessConfig, host: &str) -> Result<String, ConfigError> {
    let stream = &vmess.transport;
    let mut doc = json!({"v":"2", "ps":node.name, "add":host, "port":node.port.to_string(),
        "id":vmess.uuid, "aid":"0", "net":stream.transport, "type":"none", "tls":if vmess.tls.enabled {"tls"} else {""}});
    for (key, value) in [
        ("scy", vmess.encryption.as_ref()),
        ("sni", vmess.tls.sni.as_ref()),
        ("host", stream.ws_host.as_ref()),
        (
            "path",
            stream.ws_path.as_ref().or(stream.grpc_service.as_ref()),
        ),
    ] {
        if let Some(value) = value {
            doc[key] = json!(value);
        }
    }
    if let Some(x) = &stream.xhttp {
        doc["path"] = json!(x.path);
        if let Some(host) = &x.host {
            doc["host"] = json!(host);
        }
        doc["mode"] = json!(x.mode.as_str());
        doc["alpn"] = json!(vmess.tls.alpn.join(","));
        if let Some(extra) = xhttp_extra(x)? {
            doc["extra"] = extra;
        }
    }
    let mut out = String::from("vmess://");
    STANDARD.encode_string(doc.to_string(), &mut out);
    Ok(out)
}

fn stream_query(
    query: &mut QueryBuf<'_>,
    stream: &StreamTransportOptions,
    tls: &TlsOptions,
) -> Result<(), ConfigError> {
    query.pair("type", Some(&stream.transport));
    if let Some(x) = &stream.xhttp {
        query.pair("host", x.host.as_deref());
        query.pair("path", Some(&x.path));
        query.pair("mode", Some(x.mode.as_str()));
        if let Some(extra) = xhttp_extra(x)? {
            query.pair("extra", Some(&extra.to_string()));
        }
        query.pair("alpn", Some(&tls.alpn.join(",")));
    } else {
        query.pair("host", stream.ws_host.as_deref());
        query.pair("path", stream.ws_path.as_deref());
        query.pair("serviceName", stream.grpc_service.as_deref());
    }
    Ok(())
}

fn tls_query(query: &mut QueryBuf<'_>, tls: &TlsOptions, insecure_key: &str) {
    query.pair("sni", tls.sni.as_deref());
    if tls.skip_cert_verify {
        query.pair(insecure_key, Some("1"));
    }
    query.pair("pinSHA256", tls.pin_sha256.as_deref());
    if tls.ech_enabled {
        query.pair(
            "ech",
            Some(tls.ech_query_server_name.as_deref().unwrap_or("1")),
        );
    }
    query.pair("ech_config", tls.ech_config.as_deref());
    if let Some(pbk) = tls.reality_public_key.as_deref() {
        query.pair("security", Some("reality"));
        query.pair("pbk", Some(pbk));
        query.pair("sid", tls.reality_short_id.as_deref());
        query.pair("spx", tls.reality_spider_x.as_deref());
    }
}

fn vless_query(query: &mut QueryBuf<'_>, cfg: &VlessConfig) {
    if cfg.tls.reality_public_key.is_none() {
        query.pair(
            "security",
            Some(if cfg.tls.enabled { "tls" } else { "none" }),
        );
    }
    query.pair("encryption", cfg.encryption.as_deref());
    query.pair("flow", cfg.flow.as_deref());
    if !cfg.udp_enabled() {
        query.pair("udp", Some("0"));
    }
    query.pair(
        "packetEncoding",
        Some(if cfg.udp_encoding == VlessUdpEncoding::Native {
            "none"
        } else {
            cfg.udp_encoding.as_str()
        }),
    );
    match cfg.multiplex {
        VlessMultiplex::Off => query.pair("mux", Some("off")),
        VlessMultiplex::H2 { padding } => {
            query.pair("mux", Some("h2mux"));
            query.number("padding", Some(padding));
        }
        VlessMultiplex::Xray { tcp, udp, udp443 } => {
            query.pair("mux", Some("xray"));
            query.number("concurrency", Some(tcp.map_or(-1, |n| i32::from(n.get()))));
            query.number(
                "xudpConcurrency",
                Some(match udp {
                    VlessUdpMux::Protocol => -1,
                    VlessUdpMux::SharedTcp => 0,
                    VlessUdpMux::Separate(n) => i32::from(n.get()),
                }),
            );
            query.pair(
                "xudpProxyUDP443",
                Some(match udp443 {
                    Udp443Policy::Reject => "reject",
                    Udp443Policy::Skip => "skip",
                    Udp443Policy::Allow => "allow",
                }),
            );
        }
    }
}

fn wireguard_query(query: &mut QueryBuf<'_>, wg: &WireGuardConfig) {
    query.pair("publickey", Some(&STANDARD.encode(wg.public_key_bytes())));
    if let Some(key) = wg.preshared_key_bytes() {
        query.pair("presharedkey", Some(&STANDARD.encode(key)));
    }
    let local = wg
        .local_v4
        .map(std::net::IpAddr::V4)
        .into_iter()
        .chain(wg.local_v6.map(std::net::IpAddr::V6));
    query.list("address", local);
    query.list("allowedips", &wg.allowed_ips);
    if let Some(reserved) = wg.reserved {
        query.list("reserved", reserved);
    }
    query.number("mtu", Some(wg.mtu));
    query.number("keepalive", wg.persistent_keepalive);
    if !wg.tcp_congestion_control.is_default() {
        query.pair(
            "tcp_congestion_control",
            Some(wg.tcp_congestion_control.as_str()),
        );
    }
    if wg
        .network
        .as_deref()
        .is_some_and(|net| packet_network(net) == Ok(Some(false)))
    {
        query.pair("udp", Some("0"));
    }
}

fn uri(node: &Node) -> Result<String, ConfigError> {
    use OutboundConfig::*;
    let host = authority_host(node.host())?;
    let mut out = format!("{}://", node.protocol().as_str());
    match &node.outbound {
        Direct | Block | Chain(_) => return Err(unsupported()),
        Socks5(c) => userinfo(&mut out, c.username.as_deref(), c.password.as_deref()),
        Shadowsocks(c) => {
            let method = required(c.encryption.as_deref())?;
            let password = required(c.password.as_deref())?;
            URL_SAFE_NO_PAD.encode_string(format!("{method}:{password}"), &mut out);
            out.push('@');
        }
        Trojan(c) => userinfo(&mut out, Some(required(c.password.as_deref())?), None),
        AnyTls(c) => userinfo(&mut out, Some(required(c.password.as_deref())?), None),
        Vless(c) => userinfo(&mut out, c.uuid.as_deref(), None),
        Hysteria2(c) => {
            let auth = required(c.auth.as_deref())?;
            let (user, pass) = auth
                .split_once(':')
                .filter(|(_, p)| !p.is_empty())
                .map_or((auth, None), |(u, p)| (u, Some(p)));
            userinfo(&mut out, Some(user), pass);
        }
        Tuic(c) => userinfo(
            &mut out,
            c.uuid.as_deref(),
            Some(required(c.password.as_deref())?),
        ),
        Juicity(c) => userinfo(
            &mut out,
            c.uuid.as_deref(),
            Some(required(c.password.as_deref())?),
        ),
        WireGuard(c) => userinfo(
            &mut out,
            Some(&STANDARD.encode(c.private_key_bytes())),
            None,
        ),
        Vmess(c) => {
            // A URI-imported bracketed IPv6 host also needs the authority dialect to retain its ID.
            if !c.udp_over_tcp
                && !c.tls.skip_cert_verify
                && c.tls.pin_sha256.is_none()
                && !c.tls.ech_enabled
                && c.tls.ech_config.is_none()
                && !node.host().starts_with('[')
            {
                return vmess_json(node, c, node.host());
            }
            STANDARD.encode_string(
                format!("auto:{}@{host}:{}", required(c.uuid.as_deref())?, node.port),
                &mut out,
            );
        }
    }
    if node.vmess().is_none() {
        let _ = write!(out, "{host}:{}", node.port);
    }
    if node
        .shadowsocks()
        .is_some_and(|c| c.plugin.is_some() || c.plugin_opts.is_some())
    {
        out.push('/');
    }
    let mut query = QueryBuf::new(&mut out);
    let tls_query_key = match &node.outbound {
        Hysteria2(c) => Some((&c.quic.tls, "insecure")),
        AnyTls(c) => Some((&c.tls, "insecure")),
        Tuic(c) => Some((&c.quic.tls, "allow_insecure")),
        Juicity(c) => Some((&c.quic.tls, "allow_insecure")),
        Trojan(c) => Some((&c.tls, "allowInsecure")),
        Vmess(c) => Some((&c.tls, "allowInsecure")),
        Vless(c) => Some((&c.tls, "allowInsecure")),
        Shadowsocks(_) | Socks5(_) | WireGuard(_) | Direct | Block | Chain(_) => None,
    };
    if let Some((tls, key)) = tls_query_key {
        tls_query(&mut query, tls, key);
        if let Some(stream) = node.transport() {
            stream_query(&mut query, stream, tls)?;
        }
    }
    match &node.outbound {
        Shadowsocks(c) => match (c.plugin.as_deref(), c.plugin_opts.as_deref()) {
            (Some(plugin), Some(opts)) if !opts.is_empty() && !plugin.contains(';') => {
                query.pair("plugin", Some(&format!("{plugin};{opts}")))
            }
            (plugin, opts) => {
                query.pair("plugin", plugin);
                query.pair("plugin-opts", opts);
            }
        },
        Vmess(c) => {
            query.pair("tls", Some(if c.tls.enabled { "1" } else { "0" }));
            query.pair("scy", c.encryption.as_deref());
            if c.udp_over_tcp {
                query.pair("packetEncoding", Some("uot-v2"));
                if !c.udp_enabled() {
                    query.pair("udp", Some("0"));
                }
            }
        }
        Vless(c) => vless_query(&mut query, c),
        Hysteria2(c) => {
            query.pair("mport", c.port_hopping.as_deref());
            query.number("mhop", c.hop_interval);
            if let Some(password) = &c.obfs {
                query.pair("obfs", Some("salamander"));
                query.pair("obfs-password", Some(password));
            }
            query.number("upmbps", c.up_mbps);
            query.number("downmbps", c.down_mbps);
            query.number("initStreamReceiveWindow", c.init_stream_recv_window);
            query.number("initConnReceiveWindow", c.init_conn_recv_window);
        }
        Tuic(c) => {
            query.pair("congestion_control", c.congestion.as_deref());
            query.pair("alpn", c.alpn.as_deref());
            query.number("initStreamReceiveWindow", c.init_stream_recv_window);
            query.number("initConnReceiveWindow", c.init_conn_recv_window);
        }
        AnyTls(c) => {
            query.number("idle_session_check_interval", c.idle_session_check_interval);
            query.number("idle_session_timeout", c.idle_session_timeout);
            query.number("min_idle_session", c.min_idle_session);
        }
        WireGuard(c) => wireguard_query(&mut query, c),
        Socks5(_) | Trojan(_) | Juicity(_) | Direct | Block | Chain(_) => {}
    }
    if let Some(quic) = node.outbound.quic() {
        query.number(
            "disablePathMTUDiscovery",
            quic.disable_mtu_discovery.then_some(1),
        );
        query.number("mtu", quic.mtu);
    }
    out.push('#');
    component(&mut out, &node.name);
    Ok(out)
}

// These spellings have identical dial behavior but different in-memory representations.
fn equivalent(original: &OutboundConfig, mut imported: OutboundConfig) -> bool {
    use OutboundConfig::*;
    if *original == imported {
        return true;
    }
    if std::mem::discriminant(original) != std::mem::discriminant(&imported) {
        return false;
    }
    let restore_network = |from: &Option<String>, to: &mut Option<String>| {
        if from
            .as_deref()
            .is_some_and(|s| packet_network(s) == Ok(Some(true)))
            && to.is_none()
        {
            to.clone_from(from);
        }
    };
    let normalize_reality = |a: &TlsOptions, b: &mut TlsOptions| {
        if matches!(a.effective_reality_public_key(), Ok(Some(_))) {
            b.enabled = a.enabled;
        }
    };
    let always_tls = match original {
        Shadowsocks(a) => {
            if let Shadowsocks(b) = &mut imported
                && let Some((name, opts)) = a.plugin.as_deref().and_then(|p| p.split_once(';'))
                && b.plugin.as_deref() == Some(name)
                && (opts.is_empty()
                    || a.plugin_opts
                        .as_deref()
                        .is_none_or(|explicit| explicit == opts))
                && b.plugin_opts.as_deref()
                    == a.plugin_opts
                        .as_deref()
                        .or((!opts.is_empty()).then_some(opts))
            {
                b.plugin.clone_from(&a.plugin);
                b.plugin_opts.clone_from(&a.plugin_opts);
            }
            false
        }
        Vmess(a) => {
            if let Vmess(b) = &mut imported {
                restore_network(&a.network, &mut b.network);
                if a.udp_over_tcp && !a.udp_enabled() && b.network.as_deref() == Some("tcp") {
                    b.network.clone_from(&a.network);
                }
                if a.encryption.is_none() && b.encryption.as_deref() == Some("auto") {
                    b.encryption = None;
                }
            }
            false
        }
        Trojan(a) => {
            if let Trojan(b) = &mut imported {
                restore_network(&a.network, &mut b.network);
                normalize_reality(&a.tls, &mut b.tls);
            }
            false
        }
        Vless(a) => {
            if let Vless(b) = &mut imported {
                normalize_reality(&a.tls, &mut b.tls);
            }
            false
        }
        WireGuard(a) => {
            if let WireGuard(b) = &mut imported {
                restore_network(&a.network, &mut b.network);
            }
            false
        }
        AnyTls(a) => {
            if let AnyTls(b) = &mut imported {
                restore_network(&a.network, &mut b.network);
            }
            true
        }
        Hysteria2(_) | Tuic(_) | Juicity(_) => true,
        Socks5(_) | Direct | Block | Chain(_) => false,
    };
    if always_tls && let (Some(a), Some(b)) = (original.tls(), imported.tls_mut()) {
        b.enabled = a.enabled;
    }
    *original == imported
}

pub(super) fn encode(node: &Node) -> Result<String, ConfigError> {
    node.validate()?;
    if node.mark.is_some()
        || node.tls().is_some_and(|tls| {
            tls.ech_config_path.is_some() || !tls.alpn.is_empty() && !node.is_xhttp()
        })
        || node.transport().is_some_and(|t| !t.ws_headers.is_empty())
    {
        return Err(unsupported());
    }
    if let Some(tls) = node.tls()
        && let Some(key) = tls
            .effective_reality_public_key()
            .map_err(|_| unsupported())?
    {
        let sid = tls.reality_short_id.as_deref().unwrap_or("").trim();
        if !(node.vless().is_some() || node.trojan().is_some())
            || !crate::options::base64_decode_flexible(key).is_some_and(|k| k.len() == 32)
            || sid.len() > 16
            || !sid.len().is_multiple_of(2)
            || !sid.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(unsupported());
        }
    }
    let link = uri(node)?;
    // The import dialect can ignore unsupported claims. Compare *all* protocol fields, not just
    // the ID: options such as certificate pins and QUIC windows do not participate in identity.
    let decoded = Node::from_share_link_with_detailed_diagnostics_emit(&link, &mut |_| {})
        .map_err(|_| unsupported())?;
    if decoded.name != node.name
        || decoded.id != node.derive_id()
        || (!node.address.is_empty()
            && node.address != node.host()
            && node.address != decoded.address)
        || !equivalent(&node.outbound, decoded.outbound)
    {
        return Err(unsupported());
    }
    Ok(link)
}
