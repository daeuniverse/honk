use std::borrow::Cow;
use std::net::Ipv6Addr;

use serde::{Deserialize, Serialize};

mod draft;
mod ech;
mod headers;
mod protocol;
mod validation;
mod vless;
mod wire;
mod wireguard;
mod xhttp;

pub use draft::{DraftError, NodeDraft};
pub use ech::{
    MAX_ECH_CONFIG_BASE64_LEN, decode_and_validate_ech_config_list, ech_discovery_name,
    has_selectable_ech_v13, normalize_ech_query_name, validate_ech_config_list,
};
pub use protocol::*;
pub(crate) use validation::bind_node_collection;
pub use validation::{MAX_CHAIN_HOPS, validate_node_collection, validate_partial_node_collection};
pub use vless::*;
pub use wire::NodeSeed;
pub(crate) use wire::{FLAT_NODE_FIELDS, RawNodeSeed};
pub use wireguard::{
    WireGuardConfig, WireGuardKey, parse_wireguard_addresses, parse_wireguard_allowed_ips,
    parse_wireguard_reserved,
};
pub use xhttp::{
    DefaultXmux, XhttpDownload, XhttpMode, XhttpOptions, XhttpRange, XhttpResolvedMode,
    XrayDownload,
};
pub(crate) use xhttp::{XrayExtra, deserialize_xray_extra, present_option};

/// Deserialize a group-tag list from either an array (`["hk", "jp"]`) or a
/// single delimited string (`"hk|jp"` / `"hk, jp"`). Entries themselves may
/// also contain `,` or `|` separators.
fn deserialize_group_tags<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum GroupTags {
        List(Vec<String>),
        One(String),
    }
    let raw = GroupTags::deserialize(deserializer)?;
    let parts = match raw {
        GroupTags::List(list) => list,
        GroupTags::One(s) => vec![s],
    };
    Ok(parts
        .iter()
        .flat_map(|s| s.split([',', '|']))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect())
}

use crate::types::NodeProtocol;

/// UUID v5 namespace for content-derived node IDs ([`Node::derive_id`]).
/// Fixed arbitrary value; never change it or every persisted node identity
/// breaks.
pub const NODE_ID_NAMESPACE: uuid::Uuid =
    uuid::Uuid::from_u128(0x3d8f2e1a_9b4c_4d57_8f3a_2c6e1d0b9a7f);

/// A proxy node definition. Protocol-specific state lives in [`OutboundConfig`];
/// the outer node carries only identity, endpoint, and provenance shared by all
/// outbounds.
#[derive(Debug, Clone, PartialEq)]
pub struct Node {
    /// Stable identity derived by [`Node::derive_id`]. Chain declarations
    /// receive their canonical ID when assembled with their physical hops.
    pub id: uuid::Uuid,
    pub name: String,
    pub address: String,
    pub host: String,
    pub port: u16,
    pub outbound: OutboundConfig,
    pub mark: Option<u32>,
    pub tags: Vec<String>,
    pub subscription_id: Option<uuid::Uuid>,
    pub group_id: Option<uuid::Uuid>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

pub(super) fn default_transport() -> String {
    "tcp".to_string()
}

impl Default for Node {
    fn default() -> Self {
        Self {
            id: uuid::Uuid::nil(),
            name: String::new(),
            address: String::new(),
            host: String::new(),
            port: 0,
            outbound: OutboundConfig::default(),
            mark: None,
            tags: Vec::new(),
            subscription_id: None,
            group_id: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        }
    }
}

impl Node {
    /// Full configuration equality for runtime reuse, ignoring the two parse timestamps and
    /// the nominal port of a hopping node, whose ID covers its host and hop set.
    pub fn semantic_eq(&self, other: &Self) -> bool {
        let Self {
            id,
            name,
            address,
            host,
            port,
            outbound,
            mark,
            tags,
            subscription_id,
            group_id,
            created_at: _,
            updated_at: _,
        } = self;
        id == &other.id
            && name == &other.name
            && host == &other.host
            && (address == &other.address && port == &other.port || self.hop_ranges().is_some())
            && outbound == &other.outbound
            && mark == &other.mark
            && tags == &other.tags
            && subscription_id == &other.subscription_id
            && group_id == &other.group_id
    }

    pub fn protocol(&self) -> NodeProtocol {
        self.outbound.protocol()
    }

    /// Hop names of a proxy chain node, entry first.
    pub fn chain_hops(&self) -> Option<&[String]> {
        self.outbound.chain_hops()
    }

    /// Declare a chain whose hop names will be bound during snapshot assembly.
    pub fn chain(name: &str, hops: Vec<String>) -> Self {
        Self {
            name: name.to_owned(),
            outbound: OutboundConfig::Chain(ChainConfig::new(hops)),
            ..Self::default()
        }
    }

    /// Physical hop IDs of a bound chain, entry first.
    pub fn resolved_chain_hops(&self) -> Option<&[uuid::Uuid]> {
        match &self.outbound {
            OutboundConfig::Chain(config) => config.resolved.as_deref(),
            _ => None,
        }
    }

    fn bind_chain(&mut self, hops: std::sync::Arc<[uuid::Uuid]>) {
        let OutboundConfig::Chain(config) = &mut self.outbound else {
            unreachable!("only a chain can bind hops");
        };
        config.resolved = Some(hops);
        self.id = self.derive_id();
    }

    /// Whether this node can handshake on a supplied stream.
    pub fn supports_tunneled_dial(&self) -> bool {
        if self.tunnel_needs_dns() {
            return false;
        }
        match &self.outbound {
            OutboundConfig::Socks5(_) | OutboundConfig::Shadowsocks(_) => true,
            OutboundConfig::Trojan(_) | OutboundConfig::Vmess(_) => !self.is_xhttp(),
            OutboundConfig::Vless(config) => {
                !self.is_xhttp()
                    && !config.is_vision()
                    && !config.is_encrypted()
                    && config.tcp_path() == VlessTcpPath::Direct
            }
            OutboundConfig::Hysteria2(_)
            | OutboundConfig::Tuic(_)
            | OutboundConfig::Juicity(_)
            | OutboundConfig::AnyTls(_)
            | OutboundConfig::WireGuard(_)
            | OutboundConfig::Direct
            | OutboundConfig::Block
            | OutboundConfig::Chain(_) => false,
        }
    }

    /// QUIC and AnyTLS always perform TLS. REALITY handles its own handshake.
    pub fn uses_tls(&self) -> bool {
        self.datagram_ingress()
            || self.anytls().is_some()
            || self
                .tls()
                .is_some_and(|tls| tls.enabled && tls.effective_reality_public_key() == Ok(None))
    }

    /// The HTTPS RR owner for dynamic ECH discovery, independent of the TLS identity.
    pub fn ech_query_name(&self) -> Option<Cow<'_, str>> {
        let tls = self.tls()?;
        if !self.uses_tls() || !tls.uses_ech_discovery() {
            return None;
        }
        if let Some(name) = tls.ech_query_server_name.as_deref() {
            return Some(Cow::Borrowed(name));
        }
        match self.tls_server_name() {
            Cow::Borrowed(name) => ech_discovery_name(name).map(Cow::Borrowed),
            Cow::Owned(mut name) => {
                name.truncate(ech_discovery_name(&name)?.len());
                Some(Cow::Owned(name))
            }
        }
    }

    fn tunnel_needs_dns(&self) -> bool {
        self.ech_query_name().is_some()
    }

    pub fn datagram_ingress(&self) -> bool {
        self.protocol().capabilities().quic
    }

    pub fn accepts_chain_ingress(&self) -> bool {
        self.supports_tunneled_dial() || self.datagram_ingress() && !self.tunnel_needs_dns()
    }

    /// A non-entry stream proxy can export only the framing implemented on a supplied stream.
    pub fn accepts_chain_from(&self, front: &Node, front_is_entry: bool) -> bool {
        if !self.datagram_ingress() {
            return self.supports_tunneled_dial()
                && !matches!(
                    front.outbound,
                    OutboundConfig::Direct | OutboundConfig::Block | OutboundConfig::Chain(_)
                );
        }
        if self.tunnel_needs_dns() {
            return false;
        }
        let hopping = self
            .hysteria2()
            .is_some_and(|cfg| cfg.port_hopping.is_some());
        if !front_is_entry && !front.datagram_ingress() {
            return front.supports_tunneled_udp() && (!hopping || front.trojan().is_some());
        }
        match &front.outbound {
            OutboundConfig::Trojan(_)
            | OutboundConfig::AnyTls(_)
            | OutboundConfig::WireGuard(_) => front.network().is_none_or(|network| {
                matches!(
                    crate::options::vocab::packet_network(network),
                    Ok(Some(true))
                )
            }),
            OutboundConfig::Vless(v) => {
                let udp = v
                    .udp_path(self.port)
                    .is_some_and(|path| !hopping || path != VlessUdpPath::Native);
                udp && (!hopping
                    || v.udp_path(443).is_some()
                    || self
                        .hysteria2()
                        .and_then(|hy| hy.port_hopping.as_deref())
                        .and_then(crate::options::vocab::port_hopping_ranges)
                        .is_some_and(|ports| {
                            !ports.iter().any(|&(lo, hi)| (lo..=hi).contains(&443))
                        }))
            }
            OutboundConfig::Shadowsocks(_)
            | OutboundConfig::Socks5(_)
            | OutboundConfig::Hysteria2(_)
            | OutboundConfig::Tuic(_)
            | OutboundConfig::Juicity(_) => true,
            OutboundConfig::Vmess(v) => !hopping && v.udp_enabled(),
            OutboundConfig::Direct | OutboundConfig::Block | OutboundConfig::Chain(_) => false,
        }
    }

    /// Whether this node can frame UDP over a stream tunneled to it.
    /// VLESS Auto uses native framing here because the tunnel owns one
    /// stream and cannot open an XUDP session. Multiplexing is ineligible.
    pub fn supports_tunneled_udp(&self) -> bool {
        let can_frame = match &self.outbound {
            OutboundConfig::Vmess(v) => v.udp_enabled(),
            OutboundConfig::Trojan(_) => self.network().is_none_or(|network| {
                matches!(
                    crate::options::vocab::packet_network(network),
                    Ok(Some(true))
                )
            }),
            OutboundConfig::Vless(config) => {
                config.multiplex == VlessMultiplex::Off
                    && config.udp_enabled()
                    && matches!(
                        config.udp_encoding,
                        VlessUdpEncoding::Auto | VlessUdpEncoding::Native
                    )
            }
            _ => false,
        };
        can_frame && self.supports_tunneled_dial()
    }

    /// Explicit SNI precedes the WebSocket Host authority and the configured endpoint.
    pub fn tls_server_name(&self) -> Cow<'_, str> {
        if let Some(sni) = self.tls().and_then(|tls| tls.sni.as_deref()) {
            return Cow::Borrowed(unbracket_ipv6(sni));
        }
        if let Some(host) = self
            .transport()
            .filter(|transport| transport.transport == "ws")
            .and_then(|transport| transport.ws_host.as_deref())
        {
            if host.parse::<Ipv6Addr>().is_ok() {
                return Cow::Borrowed(host);
            }
            if let Ok(authority) = host.parse::<http::uri::Authority>() {
                let name = authority.host();
                // Authority::host stops at the first ']', even with trailing junk.
                if host.starts_with('[')
                    && name != host
                    && !host
                        .strip_prefix(name)
                        .and_then(|suffix| suffix.strip_prefix(':'))
                        .is_some_and(|port| port.parse::<u16>().is_ok())
                {
                    return Cow::Borrowed(host);
                }
                return Cow::Owned(unbracket_ipv6(name).to_owned());
            }
            if host.contains(['[', ']']) {
                return Cow::Borrowed(host);
            }
        }
        Cow::Borrowed(unbracket_ipv6(self.host()))
    }

    pub fn is_xhttp(&self) -> bool {
        self.transport()
            .is_some_and(StreamTransportOptions::is_xhttp)
    }

    /// Canonicalize the numeric endpoint, DNS case and tunnel settings at adapter boundaries.
    pub fn normalize_wireguard(&mut self) {
        if let Some(config) = self.wireguard_mut() {
            config.normalize();
            if self.host.is_empty() && self.address.matches(':').count() > 1 {
                return;
            }
            self.host = normalized_wireguard_host(self.host()).into_owned();
            self.address = if self.host.parse::<std::net::Ipv6Addr>().is_ok() {
                format!("[{}]:{}", self.host, self.port)
            } else {
                format!("{}:{}", self.host, self.port)
            };
        }
    }

    /// Canonicalize stream transports at every adapter boundary before
    /// deriving identity.
    pub fn normalize_stream_transport(&mut self) -> Result<(), (&'static str, &'static str)> {
        if let Some(transport) = self.transport_mut() {
            transport.normalize()?;
        }
        if self.is_xhttp() {
            let tls = self.tls_mut().expect("stream transports have TLS options");
            XhttpOptions::normalize_alpn(&mut tls.alpn);
            if tls.alpn.is_empty() {
                tls.alpn.push("h2".into());
            }
            tls.check_xhttp_alpn()
                .map_err(|message| ("tls_alpn", message))?;
        }
        Ok(())
    }

    pub fn xhttp_download(&self) -> Option<&XhttpDownload> {
        self.transport()?.xhttp.as_ref()?.download.as_deref()
    }

    /// The XHTTP download peer as its own dial target. Only protocol
    /// credentials and upload-only request options carry over; TLS is rebuilt
    /// so upload pins, insecure verification, ECH and REALITY never apply.
    pub fn xhttp_download_view(&self) -> Option<Node> {
        self.xhttp_download()?;
        let mut view = self.clone();
        let options = view.transport_mut()?.xhttp.as_mut()?;
        let download = options.download.take()?;
        options.path = download.path;
        options.host = download.host;
        options.headers.clear();
        options.x_padding_bytes = download.x_padding_bytes;
        view.address = format!("{}:{}", download.address, download.port);
        view.host = download.address;
        view.port = download.port;
        *view.tls_mut()? = TlsOptions {
            enabled: true,
            sni: download.server_name,
            alpn: vec!["h2".into()],
            ..TlsOptions::default()
        };
        Some(view)
    }

    /// Get the effective host (use host field or parse from address).
    pub fn host(&self) -> &str {
        if self.host.is_empty() {
            self.address.split(':').next().unwrap_or(&self.address)
        } else {
            &self.host
        }
    }

    pub fn shadowsocks(&self) -> Option<&ShadowsocksConfig> {
        match &self.outbound {
            OutboundConfig::Shadowsocks(config) => Some(config),
            _ => None,
        }
    }

    pub fn shadowsocks_mut(&mut self) -> Option<&mut ShadowsocksConfig> {
        match &mut self.outbound {
            OutboundConfig::Shadowsocks(config) => Some(config),
            _ => None,
        }
    }

    pub fn socks5(&self) -> Option<&Socks5Config> {
        match &self.outbound {
            OutboundConfig::Socks5(config) => Some(config),
            _ => None,
        }
    }

    pub fn socks5_mut(&mut self) -> Option<&mut Socks5Config> {
        match &mut self.outbound {
            OutboundConfig::Socks5(config) => Some(config),
            _ => None,
        }
    }

    pub fn trojan(&self) -> Option<&TrojanConfig> {
        match &self.outbound {
            OutboundConfig::Trojan(config) => Some(config),
            _ => None,
        }
    }

    pub fn trojan_mut(&mut self) -> Option<&mut TrojanConfig> {
        match &mut self.outbound {
            OutboundConfig::Trojan(config) => Some(config),
            _ => None,
        }
    }

    pub fn vmess(&self) -> Option<&VmessConfig> {
        match &self.outbound {
            OutboundConfig::Vmess(config) => Some(config),
            _ => None,
        }
    }

    pub fn vmess_mut(&mut self) -> Option<&mut VmessConfig> {
        match &mut self.outbound {
            OutboundConfig::Vmess(config) => Some(config),
            _ => None,
        }
    }

    pub fn vless(&self) -> Option<&VlessConfig> {
        self.outbound.vless()
    }

    pub fn vless_mut(&mut self) -> Option<&mut VlessConfig> {
        self.outbound.vless_mut()
    }

    pub fn hysteria2(&self) -> Option<&Hysteria2Config> {
        match &self.outbound {
            OutboundConfig::Hysteria2(config) => Some(config),
            _ => None,
        }
    }

    pub fn hysteria2_mut(&mut self) -> Option<&mut Hysteria2Config> {
        match &mut self.outbound {
            OutboundConfig::Hysteria2(config) => Some(config),
            _ => None,
        }
    }

    pub fn tuic(&self) -> Option<&TuicConfig> {
        match &self.outbound {
            OutboundConfig::Tuic(config) => Some(config),
            _ => None,
        }
    }

    pub fn tuic_mut(&mut self) -> Option<&mut TuicConfig> {
        match &mut self.outbound {
            OutboundConfig::Tuic(config) => Some(config),
            _ => None,
        }
    }

    pub fn juicity(&self) -> Option<&JuicityConfig> {
        match &self.outbound {
            OutboundConfig::Juicity(config) => Some(config),
            _ => None,
        }
    }

    pub fn juicity_mut(&mut self) -> Option<&mut JuicityConfig> {
        match &mut self.outbound {
            OutboundConfig::Juicity(config) => Some(config),
            _ => None,
        }
    }

    pub fn anytls(&self) -> Option<&AnyTlsConfig> {
        match &self.outbound {
            OutboundConfig::AnyTls(config) => Some(config),
            _ => None,
        }
    }

    pub fn anytls_mut(&mut self) -> Option<&mut AnyTlsConfig> {
        match &mut self.outbound {
            OutboundConfig::AnyTls(config) => Some(config),
            _ => None,
        }
    }

    pub fn wireguard(&self) -> Option<&WireGuardConfig> {
        match &self.outbound {
            OutboundConfig::WireGuard(config) => Some(config),
            _ => None,
        }
    }

    pub fn wireguard_mut(&mut self) -> Option<&mut WireGuardConfig> {
        match &mut self.outbound {
            OutboundConfig::WireGuard(config) => Some(config),
            _ => None,
        }
    }

    pub fn tls(&self) -> Option<&TlsOptions> {
        self.outbound.tls()
    }

    pub fn tls_mut(&mut self) -> Option<&mut TlsOptions> {
        self.outbound.tls_mut()
    }

    pub fn transport(&self) -> Option<&StreamTransportOptions> {
        self.outbound.transport()
    }

    pub fn transport_mut(&mut self) -> Option<&mut StreamTransportOptions> {
        self.outbound.transport_mut()
    }

    pub fn network(&self) -> Option<&str> {
        self.outbound.network()
    }

    fn hop_ranges(&self) -> Option<Vec<(u16, u16)>> {
        crate::options::vocab::port_hopping_ranges(self.hysteria2()?.port_hopping.as_deref()?)
    }

    pub(crate) fn identity_material(&self) -> String {
        let host = if self.wireguard().is_some() {
            normalized_wireguard_host(self.host())
        } else {
            Cow::Borrowed(self.host())
        };
        // Hopping never dials the nominal port, which some providers draw at
        // random for each fetch, so the hop set stands in for it.
        let port = match self.hop_ranges() {
            Some(ranges) => ranges
                .iter()
                .map(|(low, high)| format!("{low}-{high}"))
                .collect::<Vec<_>>()
                .join(","),
            None => self.port.to_string(),
        };
        format!(
            "{}|{}|{}|{}|{}",
            self.protocol().as_str(),
            identity_field(&host),
            port,
            self.outbound.credential_fingerprint(),
            self.outbound.dial_shape_fingerprint()
        )
    }

    /// Content-derived stable identity: UUID v5 over
    /// `protocol|host|port|credential-fingerprint|dial-shape`, with the hop set
    /// as the port of a hopping Hysteria2 node.
    /// Explicit ALPN and ECH query names derive successive child UUIDs from the legacy ID.
    /// Chains use their ordered physical hop IDs and have a nil derivation until bound.
    pub fn derive_id(&self) -> uuid::Uuid {
        if let OutboundConfig::Chain(chain) = &self.outbound {
            let Some(hops) = chain.resolved.as_deref() else {
                return uuid::Uuid::nil();
            };
            const PREFIX: &[u8] = b"chain|";
            let mut material = [0; PREFIX.len() + 16 * MAX_CHAIN_HOPS];
            let (prefix, tail) = material.split_at_mut(PREFIX.len());
            prefix.copy_from_slice(PREFIX);
            for (slot, id) in tail.as_chunks_mut::<16>().0.iter_mut().zip(hops) {
                *slot = *id.as_bytes();
            }
            return uuid::Uuid::new_v5(
                &NODE_ID_NAMESPACE,
                &material[..PREFIX.len() + 16 * hops.len()],
            );
        }
        let material = self.identity_material();
        let mut id = uuid::Uuid::new_v5(&NODE_ID_NAMESPACE, material.as_bytes());
        let Some(tls) = self.tls() else {
            return id;
        };
        if !tls.alpn.is_empty() {
            let alpn = serde_json::to_vec(&("tls-alpn", &tls.alpn))
                .expect("TLS ALPN strings are JSON serializable");
            id = uuid::Uuid::new_v5(&id, &alpn);
        }
        if let Some(name) = &tls.ech_query_server_name {
            let query = serde_json::to_vec(&("ech-query-server-name-v1", name))
                .expect("ECH query names are JSON serializable");
            id = uuid::Uuid::new_v5(&id, &query);
        }
        id
    }
}

/// Project a bracketed IPv6 literal to its TLS name without rewriting the endpoint.
pub fn unbracket_ipv6(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .filter(|s| s.parse::<Ipv6Addr>().is_ok())
        .unwrap_or(host)
}

fn normalized_wireguard_host(host: &str) -> Cow<'_, str> {
    let literal = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = literal.parse::<std::net::IpAddr>() {
        Cow::Owned(ip.to_string())
    } else if host.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Cow::Owned(host.to_ascii_lowercase())
    } else {
        Cow::Borrowed(host)
    }
}

/// Escape raw identity fields without changing ordinary nodes' legacy material.
/// Both `|` and `\` must be escaped so different field splits stay distinct (#193).
fn identity_field(value: &str) -> Cow<'_, str> {
    let escapes = value
        .bytes()
        .filter(|byte| matches!(byte, b'|' | b'\\'))
        .count();
    if escapes == 0 {
        return Cow::Borrowed(value);
    }
    let mut escaped = String::with_capacity(value.len() + escapes);
    for character in value.chars() {
        if matches!(character, '|' | '\\') {
            escaped.push('\\');
        }
        escaped.push(character);
    }
    Cow::Owned(escaped)
}

/// A group of nodes for load balancing / failover.
///
/// Modeled after sing-box's outbound groups, plus the built-in Score policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(remote = "Self")]
pub struct Group {
    pub id: uuid::Uuid,
    pub name: String,
    /// Configured client icon, passed through without fetching or normalization.
    pub icon: Option<String>,
    /// Group selection policy.
    pub policy: GroupPolicy,
    /// Node UUIDs that belong to this group.
    pub nodes: Vec<uuid::Uuid>,
    /// Filter expressions for member resolution.
    pub filters: Vec<String>,
    /// Tags of nested sub-groups (sing-box style nested outbounds): each
    /// tag names another group whose current selection becomes a member
    /// candidate of this group. Cycles are broken at GroupManager
    /// construction (the cycle-closing edge is dropped with a warning).
    ///
    /// Accepts either an array (`groups = ["hk", "jp"]`) or a single
    /// delimited string (`groups = "hk|jp"` or `"hk, jp"`).
    pub groups: Vec<String>,
    /// Initial Selector member tag (node or subgroup) when no valid runtime choice exists.
    /// Missing/non-member defaults use the first existing member; health does not replace a choice.
    pub default: Option<String>,
    /// Explicit fallback for the caller when the group's policy has no available selection.
    /// Can be "direct", "block", another group name, or a node name.
    pub final_outbound: Option<String>,
    /// Append this proxy to the selected leaf's TCP hops. A terminal `block` never dials it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit: Option<String>,
    /// URL for health checks (overrides global tcp_check_url).
    pub check_url: Option<String>,
    /// Retained interval metadata; runtime checks use the global interval.
    pub check_interval: Option<u64>,
    /// Minimum latency difference (ms) before switching the URLTest selection.
    /// Default: 50; the runtime applies a minimum of one millisecond.
    /// Serialized only when `own.tolerance` is set.
    #[serde(skip_serializing)]
    pub tolerance: u64,
    /// Inactivity threshold in seconds before member probes pause; `None`
    /// uses 1800 seconds.
    /// Zero makes the group immediately idle between selections.
    pub idle_timeout: Option<u64>,
    /// Close owned connections when the selected member changes.
    /// Serialized only when `own.interrupt_connections` is set.
    #[serde(skip_serializing)]
    pub interrupt_connections: bool,
    /// Prefer the TCP choice for eligible automatic UDP selections (default true).
    #[serde(skip_serializing)]
    pub tcp_udp_affinity: bool,
    /// Source metadata used when resolving group defaults.
    #[serde(skip)]
    pub own: OwnOptions,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

impl Default for Group {
    fn default() -> Self {
        Self {
            id: uuid::Uuid::new_v4(),
            name: String::new(),
            icon: None,
            policy: GroupPolicy::default(),
            nodes: Vec::new(),
            filters: Vec::new(),
            groups: Vec::new(),
            default: None,
            final_outbound: None,
            exit: None,
            check_url: None,
            check_interval: None,
            tolerance: default_tolerance(),
            idle_timeout: None,
            interrupt_connections: false,
            tcp_udp_affinity: true,
            own: OwnOptions::default(),
            created_at: chrono::Utc::now(),
        }
    }
}

/// Source metadata for inherited group options and implicit membership.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OwnOptions {
    pub tolerance: bool,
    pub interrupt_connections: bool,
    pub tcp_udp_affinity: bool,
    /// Whether source resolution opted this unfiltered group into all proxy nodes.
    #[doc(hidden)]
    pub implicit_all_nodes: bool,
}

impl Serialize for Group {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Wire<'a> {
            #[serde(flatten, serialize_with = "Group::serialize")]
            group: &'a Group,
            #[serde(skip_serializing_if = "Option::is_none")]
            tolerance: Option<u64>,
            #[serde(skip_serializing_if = "Option::is_none")]
            interrupt_connections: Option<bool>,
            #[serde(skip_serializing_if = "Option::is_none")]
            tcp_udp_affinity: Option<bool>,
        }
        Wire {
            group: self,
            tolerance: self.own.tolerance.then_some(self.tolerance),
            interrupt_connections: self
                .own
                .interrupt_connections
                .then_some(self.interrupt_connections),
            tcp_udp_affinity: self.own.tcp_udp_affinity.then_some(self.tcp_udp_affinity),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Group {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Preserve explicit values even when they equal the engine defaults.
        #[derive(Deserialize)]
        #[serde(rename = "Group")]
        struct Wire {
            #[serde(default = "uuid::Uuid::new_v4")]
            id: uuid::Uuid,
            name: String,
            #[serde(default)]
            icon: Option<String>,
            #[serde(default)]
            policy: GroupPolicy,
            #[serde(default)]
            nodes: Vec<uuid::Uuid>,
            #[serde(default)]
            filters: Vec<String>,
            #[serde(default, deserialize_with = "deserialize_group_tags")]
            groups: Vec<String>,
            #[serde(default)]
            default: Option<String>,
            #[serde(default)]
            final_outbound: Option<String>,
            #[serde(default)]
            exit: Option<String>,
            #[serde(default)]
            check_url: Option<String>,
            #[serde(default)]
            check_interval: Option<u64>,
            #[serde(default)]
            tolerance: Option<u64>,
            #[serde(default)]
            idle_timeout: Option<u64>,
            #[serde(default)]
            interrupt_connections: Option<bool>,
            #[serde(default)]
            tcp_udp_affinity: Option<bool>,
            #[serde(default = "chrono::Utc::now")]
            created_at: chrono::DateTime<chrono::Utc>,
        }
        let wire = Wire::deserialize(deserializer)?;
        Ok(Group {
            id: wire.id,
            name: wire.name,
            icon: wire.icon,
            policy: wire.policy,
            nodes: wire.nodes,
            filters: wire.filters,
            groups: wire.groups,
            default: wire.default,
            final_outbound: wire.final_outbound,
            exit: wire.exit,
            check_url: wire.check_url,
            check_interval: wire.check_interval,
            tolerance: wire.tolerance.unwrap_or_else(default_tolerance),
            idle_timeout: wire.idle_timeout,
            interrupt_connections: wire.interrupt_connections.unwrap_or_default(),
            tcp_udp_affinity: wire.tcp_udp_affinity.unwrap_or(true),
            own: OwnOptions {
                tolerance: wire.tolerance.is_some(),
                interrupt_connections: wire.interrupt_connections.is_some(),
                tcp_udp_affinity: wire.tcp_udp_affinity.is_some(),
                ..Default::default()
            },
            created_at: wire.created_at,
        })
    }
}

impl Group {
    pub(crate) const INVALID_ICON: &'static str =
        "icon must be an absolute http(s) URL or data URI of at most 2048 characters";

    pub fn valid_icon(value: &str) -> bool {
        if value.chars().count() > 2048
            || value.chars().any(char::is_whitespace)
            || value.chars().any(char::is_control)
        {
            return false;
        }
        let Ok(url) = url::Url::parse(value) else {
            return false;
        };
        match url.scheme() {
            "http" | "https" => {
                value
                    .split_once(':')
                    .is_some_and(|(_, rest)| rest.starts_with("//"))
                    && url.host_str().is_some()
                    && url.username().is_empty()
                    && url.password().is_none()
            }
            "data" => url.path().contains(','),
            _ => false,
        }
    }
}

fn default_tolerance() -> u64 {
    50
}

/// Group policy for node selection — matches sing-box's outbound group types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum GroupPolicy {
    /// Manual selection — valid runtime choice, then valid `Group.default`, then first existing member.
    /// Health never switches TCP or UDP to another member; missing/non-member tags are resolved again.
    /// Same-name nodes resolve to the first matching member in declaration order.
    /// The caller may apply an explicit final, or retry the same sole TCP leaf within this path.
    #[default]
    Selector,
    /// Auto-select lowest-latency node with tolerance (like sing-box urltest).
    /// UDP prefers an eligible TCP selection unless affinity is disabled.
    URLTest,
    /// Round-robin across alive nodes (dae `roundrobin`). Each group keeps an
    /// independent rotation counter.
    #[serde(alias = "roundrobin")]
    LoadBalance,
    /// Keep the first live member until it fails or UDP can follow TCP again.
    Fallback,
    /// Reliability-aware automatic selection trained by real connection outcomes.
    Score,
}

impl GroupPolicy {
    /// Serde wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Selector => "selector",
            Self::URLTest => "urltest",
            Self::LoadBalance => "loadbalance",
            Self::Fallback => "fallback",
            Self::Score => "score",
        }
    }
}

#[cfg(test)]
mod tests;
