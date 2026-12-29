use std::collections::BTreeMap;

use serde::de::{DeserializeSeed, Error as _};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::validation::{ValidationFailure, semantic_error};
use super::xhttp::deserialize_xhttp;
use crate::datapath::TcpCongestionControl;
use crate::diagnostic::{
    DetailedDiagnostic, DiagnosticSources, SafeValue, SettingPath, SourceRef,
    report_detailed_diagnostics,
};
use crate::options::vocab::{coalesce_equal, optional_flow, packet_network};
use crate::types::NodeProtocol;

use super::{
    AnyTlsConfig, Hysteria2Config, JuicityConfig, Node, OutboundConfig, QuicOptions,
    ShadowsocksConfig, Socks5Config, StreamTransportOptions, TlsOptions, TrojanConfig, TuicConfig,
    VlessConfig, VlessMultiplex, VlessUdpEncoding, VmessConfig, WireGuardConfig, WireGuardKey,
    parse_wireguard_addresses,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum RawVlessMode {
    #[default]
    Missing,
    Null,
    Legacy,
    Incompatible,
}

impl<'de> Deserialize<'de> for RawVlessMode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl<'value> serde::de::Visitor<'value> for Visitor {
            type Value = RawVlessMode;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a legacy VLESS mode string or null")
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                match value {
                    "legacy" => Ok(RawVlessMode::Legacy),
                    "auto" | "native" | "uot-v2" | "h2mux" | "h2mux-padded" | "xudp"
                    | "mux-cool" => Ok(RawVlessMode::Incompatible),
                    _ => Err(E::unknown_variant(
                        value,
                        &[
                            "legacy",
                            "auto",
                            "native",
                            "uot-v2",
                            "h2mux",
                            "h2mux-padded",
                            "xudp",
                            "mux-cool",
                        ],
                    )),
                }
            }

            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(RawVlessMode::Null)
            }

            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(RawVlessMode::Null)
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

fn raw_presence<'de, D: Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    serde::de::IgnoredAny::deserialize(deserializer)?;
    Ok(true)
}

macro_rules! flat_node_wire {
    ($lt:lifetime; $( $(#[$input_attr:meta])* $field:ident: $input:ty $(=> $(#[$output_attr:meta])* $output:ty)? ),* $(,)?) => {
        pub(crate) const FLAT_NODE_FIELDS: &[&str] = &[$(stringify!($field),)* "peers"];

        #[derive(Debug, Clone, PartialEq, Deserialize)]
        struct FlatNode { $( $(#[$input_attr])* $field: $input, )* }

        #[derive(Default, Serialize)]
        #[serde(rename = "Node")]
        struct WireOptions<$lt> { $( $( $(#[$output_attr])* $field: $output, )? )* }
    };
}

flat_node_wire! { 'a;
    #[serde(default)] id: uuid::Uuid => uuid::Uuid,
    name: String => &'a str,
    protocol: NodeProtocol => NodeProtocol,
    address: String => &'a str,
    #[serde(default)] host: String => &'a str,
    port: u16 => u16,
    #[serde(default)] username: Option<String> => Option<&'a str>,
    #[serde(default)] password: Option<String> => Option<&'a str>,
    #[serde(default)] encryption: Option<String> => Option<&'a str>,
    #[serde(default)] vless_mode: RawVlessMode => #[serde(skip_serializing_if = "Option::is_none")] Option<&'a str>,
    #[serde(default)] udp_over_tcp: bool => #[serde(skip_serializing_if = "Option::is_none")] Option<bool>,
    #[serde(default)] packet_encoding: Option<VlessUdpEncoding> => #[serde(skip_serializing_if = "Option::is_none")] Option<VlessUdpEncoding>,
    #[serde(default)] multiplex: Option<VlessMultiplex> => #[serde(skip_serializing_if = "Option::is_none")] Option<&'a VlessMultiplex>,
    #[serde(default)] plugin: Option<String> => Option<&'a str>,
    #[serde(default)] plugin_opts: Option<String> => Option<&'a str>,
    #[serde(default = "super::default_transport")] transport: String => &'a str,
    #[serde(default, deserialize_with = "deserialize_xhttp")] xhttp: Option<super::XhttpOptions> => #[serde(skip_serializing_if = "Option::is_none")] Option<&'a super::XhttpOptions>,
    #[serde(default)] tls: bool => bool,
    #[serde(default)] sni: Option<String> => Option<&'a str>,
    #[serde(default)] tls_alpn: Vec<String> => #[serde(skip_serializing_if = "Option::is_none")] Option<&'a [String]>,
    #[serde(default)] skip_cert_verify: bool => bool,
    #[serde(default)] ech_enabled: bool => bool,
    #[serde(default)] ech_config: Option<String> => Option<&'a str>,
    #[serde(default)] ech_config_path: Option<String> => Option<&'a str>,
    #[serde(default)] ech_query_server_name: Option<String> => #[serde(skip_serializing_if = "Option::is_none")] Option<&'a str>,
    #[serde(default)] reality_public_key: Option<String> => Option<&'a str>,
    #[serde(default)] reality_short_id: Option<String> => Option<&'a str>,
    #[serde(default)] reality_spider_x: Option<String> => Option<&'a str>,
    #[serde(default)] flow: Option<String> => Option<&'a str>,
    #[serde(default)] network: Option<String> => Option<&'a str>,
    #[serde(default)] ws_path: Option<String> => Option<&'a str>,
    #[serde(default)] ws_host: Option<String> => Option<&'a str>,
    #[serde(default)] ws_headers: BTreeMap<String, String> => #[serde(skip_serializing_if = "Option::is_none")] Option<&'a BTreeMap<String, String>>,
    #[serde(default)] grpc_service: Option<String> => Option<&'a str>,
    #[serde(default)] hy2_auth: Option<String> => Option<&'a str>,
    #[serde(default)] hy2_obfs: Option<String> => Option<&'a str>,
    #[serde(default)] hy2_up_mbps: Option<u32> => Option<u32>,
    #[serde(default)] hy2_down_mbps: Option<u32> => Option<u32>,
    #[serde(default)] hy2_port_hopping: Option<String> => Option<&'a str>,
    #[serde(default)] hy2_hop_interval: Option<u64> => Option<u64>,
    #[serde(default)] tls_pin_sha256: Option<String> => Option<&'a str>,
    #[serde(default)] hy2_init_stream_recv_window: Option<u64> => Option<u64>,
    #[serde(default)] hy2_init_conn_recv_window: Option<u64> => Option<u64>,
    #[serde(default)] hy2_disable_mtu_discovery: Option<bool> => Option<bool>,
    #[serde(default)] quic_disable_mtu_discovery: Option<bool> => #[serde(skip_serializing_if = "Option::is_none")] Option<bool>,
    #[serde(default)] quic_mtu: Option<u16> => Option<u16>,
    #[serde(default)] tuic_uuid: Option<String> => Option<&'a str>,
    #[serde(default)] tuic_password: Option<String> => Option<&'a str>,
    #[serde(default)] tuic_congestion: Option<String> => Option<&'a str>,
    #[serde(default)] tuic_alpn: Option<String> => Option<&'a str>,
    #[serde(default)] tuic_init_stream_recv_window: Option<u64> => Option<u64>,
    #[serde(default)] tuic_init_conn_recv_window: Option<u64> => Option<u64>,
    #[serde(default)] juicity_uuid: Option<String> => Option<&'a str>,
    #[serde(default)] juicity_password: Option<String> => Option<&'a str>,
    #[serde(default)] anytls_password: Option<String> => Option<&'a str>,
    #[serde(default)] anytls_min_idle_session: Option<usize> => Option<usize>,
    #[serde(default)] anytls_idle_session_check_interval: Option<u64> => Option<u64>,
    #[serde(default)] anytls_idle_session_timeout: Option<u64> => Option<u64>,
    #[serde(default)] wg_private_key: Option<WireGuardKey> => #[serde(skip_serializing_if = "Option::is_none")] Option<&'a WireGuardKey>,
    #[serde(default)] wg_public_key: Option<WireGuardKey> => #[serde(skip_serializing_if = "Option::is_none")] Option<&'a WireGuardKey>,
    #[serde(default)] wg_preshared_key: Option<WireGuardKey> => #[serde(skip_serializing_if = "Option::is_none")] Option<&'a WireGuardKey>,
    #[serde(default)] wg_addresses: Vec<String> => #[serde(skip_serializing_if = "Option::is_none")] Option<Vec<std::net::IpAddr>>,
    #[serde(default)] wg_mtu: Option<u16> => #[serde(skip_serializing_if = "Option::is_none")] Option<u16>,
    #[serde(default)] wg_keepalive: Option<u16> => #[serde(skip_serializing_if = "Option::is_none")] Option<u16>,
    #[serde(default)] wg_reserved: Option<[u8; 3]> => #[serde(skip_serializing_if = "Option::is_none")] Option<[u8; 3]>,
    #[serde(default)] wg_allowed_ips: Option<Vec<ipnet::IpNet>> => #[serde(skip_serializing_if = "Option::is_none")] Option<&'a [ipnet::IpNet]>,
    #[serde(default)] wg_tcp_congestion_control: Option<TcpCongestionControl> => #[serde(skip_serializing_if = "Option::is_none")] Option<TcpCongestionControl>,
    #[serde(default, rename = "peers", alias = "wg_peers", deserialize_with = "raw_presence")] wg_peers: bool,
    #[serde(default)] hops: Vec<String> => #[serde(skip_serializing_if = "Option::is_none")] Option<&'a [String]>,
    #[serde(default)] mark: Option<u32> => Option<u32>,
    #[serde(default)] tags: Vec<String> => &'a [String],
    #[serde(default)] subscription_id: Option<uuid::Uuid> => Option<uuid::Uuid>,
    #[serde(default)] group_id: Option<uuid::Uuid> => Option<uuid::Uuid>,
    #[serde(default = "chrono::Utc::now")] created_at: chrono::DateTime<chrono::Utc> => chrono::DateTime<chrono::Utc>,
    #[serde(default = "chrono::Utc::now")] updated_at: chrono::DateTime<chrono::Utc> => chrono::DateTime<chrono::Utc>,
}

impl FlatNode {
    fn resolve_aliases(&mut self) -> Result<(), ValidationFailure> {
        fn resolve(
            field: &'static str,
            dedicated: Option<String>,
            generic: Option<String>,
        ) -> Result<Option<String>, ValidationFailure> {
            coalesce_equal(
                [Ok(dedicated), Ok(generic)],
                "credential aliases must agree",
            )
            .map_err(|message| ValidationFailure::new(Some(field), message))
        }

        match self.protocol {
            NodeProtocol::Hysteria2 => {
                self.hy2_auth = resolve("hy2_auth", self.hy2_auth.take(), self.password.take())?;
                self.quic_disable_mtu_discovery = coalesce_equal(
                    [
                        Ok(self.hy2_disable_mtu_discovery.take()),
                        Ok(self.quic_disable_mtu_discovery),
                    ],
                    "MTU discovery aliases must agree",
                )
                .map_err(|msg| ValidationFailure::new(Some("quic_disable_mtu_discovery"), msg))?;
            }
            NodeProtocol::Tuic => {
                self.tuic_uuid = resolve("tuic_uuid", self.tuic_uuid.take(), self.username.take())?;
                self.tuic_password = resolve(
                    "tuic_password",
                    self.tuic_password.take(),
                    self.password.take(),
                )?;
            }
            NodeProtocol::Juicity => {
                self.juicity_uuid = resolve(
                    "juicity_uuid",
                    self.juicity_uuid.take(),
                    self.username.take(),
                )?;
                self.juicity_password = resolve(
                    "juicity_password",
                    self.juicity_password.take(),
                    self.password.take(),
                )?;
            }
            NodeProtocol::AnyTLS => {
                self.anytls_password = resolve(
                    "anytls_password",
                    self.anytls_password.take(),
                    self.password.take(),
                )?;
            }
            _ => {}
        }
        Ok(())
    }

    fn strip_protocol_incompatible_fields(
        &mut self,
        diagnostics: &mut Vec<DetailedDiagnostic>,
        source: &SourceRef,
        setting: &SettingPath,
    ) {
        let capabilities = self.protocol.capabilities();
        let stream = capabilities.stream;
        let tls = capabilities.tls;
        let reality = stream;
        let unused_username_credential = if self.username.is_some() {
            match self.protocol {
                NodeProtocol::Trojan | NodeProtocol::VLess
                    if self.password.as_deref().is_none_or(str::is_empty) =>
                {
                    Some("password")
                }
                NodeProtocol::Hysteria2
                    if self
                        .hy2_auth
                        .as_deref()
                        .or(self.password.as_deref())
                        .is_none_or(str::is_empty) =>
                {
                    Some("hy2_auth/password")
                }
                NodeProtocol::AnyTLS
                    if self
                        .password
                        .as_deref()
                        .or(self.anytls_password.as_deref())
                        .is_none_or(str::is_empty) =>
                {
                    Some("password/anytls_password")
                }
                _ => None,
            }
        } else {
            None
        };
        let mut dropped = Vec::new();
        macro_rules! strip {
            ($condition:expr, $field:ident) => {
                if $condition {
                    let _ = std::mem::take(&mut self.$field);
                    dropped.push(stringify!($field));
                }
            };
        }

        strip!(
            self.username.is_some()
                && (unused_username_credential.is_some()
                    || !matches!(
                        self.protocol,
                        NodeProtocol::Socks5
                            | NodeProtocol::Trojan
                            | NodeProtocol::VLess
                            | NodeProtocol::Hysteria2
                            | NodeProtocol::Tuic
                            | NodeProtocol::Juicity
                            | NodeProtocol::AnyTLS
                    )),
            username
        );
        strip!(
            self.password.is_some()
                && matches!(
                    self.protocol,
                    NodeProtocol::Direct
                        | NodeProtocol::Block
                        | NodeProtocol::Chain
                        | NodeProtocol::WireGuard
                ),
            password
        );
        strip!(
            self.encryption.is_some()
                && !matches!(
                    self.protocol,
                    NodeProtocol::SS | NodeProtocol::VMess | NodeProtocol::VLess
                ),
            encryption
        );
        strip!(
            self.vless_mode == RawVlessMode::Incompatible && self.protocol != NodeProtocol::VLess,
            vless_mode
        );
        strip!(
            self.protocol != NodeProtocol::VLess
                && self
                    .packet_encoding
                    .is_some_and(|encoding| encoding != VlessUdpEncoding::Auto),
            packet_encoding
        );
        strip!(
            self.udp_over_tcp && self.protocol != NodeProtocol::VMess,
            udp_over_tcp
        );
        strip!(
            self.protocol != NodeProtocol::VLess
                && self
                    .multiplex
                    .is_some_and(|multiplex| multiplex != VlessMultiplex::Off),
            multiplex
        );
        strip!(
            self.plugin.is_some() && self.protocol != NodeProtocol::SS,
            plugin
        );
        strip!(
            !self.hops.is_empty() && self.protocol != NodeProtocol::Chain,
            hops
        );
        strip!(
            self.plugin_opts.is_some() && self.protocol != NodeProtocol::SS,
            plugin_opts
        );
        strip!(self.transport != "tcp" && !stream, transport);
        strip!(self.tls && !tls, tls);
        strip!(self.sni.is_some() && !tls, sni);
        strip!(self.skip_cert_verify && !tls, skip_cert_verify);
        strip!(self.ech_enabled && !tls, ech_enabled);
        strip!(self.ech_config.is_some() && !tls, ech_config);
        strip!(self.ech_config_path.is_some() && !tls, ech_config_path);
        strip!(
            self.ech_query_server_name.is_some() && !tls,
            ech_query_server_name
        );
        strip!(
            self.reality_public_key.is_some() && !reality,
            reality_public_key
        );
        strip!(
            self.reality_short_id.is_some() && !reality,
            reality_short_id
        );
        strip!(
            self.reality_spider_x.is_some() && !reality,
            reality_spider_x
        );
        strip!(
            self.flow.is_some() && self.protocol != NodeProtocol::VLess,
            flow
        );
        strip!(
            self.network.is_some()
                && !matches!(
                    self.protocol,
                    NodeProtocol::Trojan
                        | NodeProtocol::VMess
                        | NodeProtocol::VLess
                        | NodeProtocol::AnyTLS
                        | NodeProtocol::WireGuard
                ),
            network
        );
        strip!(self.ws_path.is_some() && !stream, ws_path);
        strip!(self.ws_host.is_some() && !stream, ws_host);
        strip!(!self.ws_headers.is_empty() && !stream, ws_headers);
        strip!(self.grpc_service.is_some() && !stream, grpc_service);

        let hy2 = self.protocol == NodeProtocol::Hysteria2;
        strip!(self.hy2_auth.is_some() && !hy2, hy2_auth);
        strip!(self.hy2_obfs.is_some() && !hy2, hy2_obfs);
        strip!(self.hy2_up_mbps.is_some() && !hy2, hy2_up_mbps);
        strip!(self.hy2_down_mbps.is_some() && !hy2, hy2_down_mbps);
        strip!(self.hy2_port_hopping.is_some() && !hy2, hy2_port_hopping);
        strip!(self.hy2_hop_interval.is_some() && !hy2, hy2_hop_interval);
        strip!(
            self.hy2_init_stream_recv_window.is_some() && !hy2,
            hy2_init_stream_recv_window
        );
        strip!(
            self.hy2_init_conn_recv_window.is_some() && !hy2,
            hy2_init_conn_recv_window
        );
        strip!(
            self.hy2_disable_mtu_discovery.is_some() && !hy2,
            hy2_disable_mtu_discovery
        );

        let quic = capabilities.quic;
        strip!(
            self.quic_disable_mtu_discovery.is_some() && !quic,
            quic_disable_mtu_discovery
        );
        strip!(self.tls_pin_sha256.is_some() && !tls, tls_pin_sha256);
        strip!(self.quic_mtu.is_some() && !quic, quic_mtu);

        let tuic = self.protocol == NodeProtocol::Tuic;
        strip!(self.tuic_uuid.is_some() && !tuic, tuic_uuid);
        strip!(self.tuic_password.is_some() && !tuic, tuic_password);
        strip!(self.tuic_congestion.is_some() && !tuic, tuic_congestion);
        strip!(self.tuic_alpn.is_some() && !tuic, tuic_alpn);
        strip!(
            self.tuic_init_stream_recv_window.is_some() && !tuic,
            tuic_init_stream_recv_window
        );
        strip!(
            self.tuic_init_conn_recv_window.is_some() && !tuic,
            tuic_init_conn_recv_window
        );

        let juicity = self.protocol == NodeProtocol::Juicity;
        strip!(self.juicity_uuid.is_some() && !juicity, juicity_uuid);
        strip!(
            self.juicity_password.is_some() && !juicity,
            juicity_password
        );

        let anytls = self.protocol == NodeProtocol::AnyTLS;
        strip!(self.anytls_password.is_some() && !anytls, anytls_password);
        strip!(
            self.anytls_min_idle_session.is_some() && !anytls,
            anytls_min_idle_session
        );
        strip!(
            self.anytls_idle_session_check_interval.is_some() && !anytls,
            anytls_idle_session_check_interval
        );
        strip!(
            self.anytls_idle_session_timeout.is_some() && !anytls,
            anytls_idle_session_timeout
        );
        let wireguard = self.protocol == NodeProtocol::WireGuard;
        strip!(self.wg_private_key.is_some() && !wireguard, wg_private_key);
        strip!(self.wg_public_key.is_some() && !wireguard, wg_public_key);
        strip!(
            self.wg_preshared_key.is_some() && !wireguard,
            wg_preshared_key
        );
        strip!(!self.wg_addresses.is_empty() && !wireguard, wg_addresses);
        strip!(self.wg_mtu.is_some() && !wireguard, wg_mtu);
        strip!(self.wg_keepalive.is_some() && !wireguard, wg_keepalive);
        strip!(self.wg_reserved.is_some() && !wireguard, wg_reserved);
        strip!(self.wg_allowed_ips.is_some() && !wireguard, wg_allowed_ips);
        strip!(
            self.wg_tcp_congestion_control.is_some() && !wireguard,
            wg_tcp_congestion_control
        );

        if !dropped.is_empty() {
            diagnostics.push(DetailedDiagnostic::warning(
                "incompatible-node-fields",
                source.clone(),
                setting.clone(),
                SafeValue::Fields(dropped),
                if unused_username_credential.is_some() {
                    "credential field is empty; username is not used by this protocol"
                } else {
                    "ignoring protocol-incompatible fields"
                },
            ));
        }
    }

    fn take_quic(&mut self) -> QuicOptions {
        QuicOptions {
            tls: self.take_tls(),
            mtu: self.quic_mtu,
            disable_mtu_discovery: self.quic_disable_mtu_discovery.unwrap_or(false),
        }
    }

    fn take_tls(&mut self) -> TlsOptions {
        if let Some(name) = &mut self.ech_query_server_name {
            name.make_ascii_lowercase();
        }
        TlsOptions {
            enabled: self.tls,
            sni: self.sni.take(),
            skip_cert_verify: self.skip_cert_verify,
            ech_enabled: self.ech_enabled,
            ech_config: self.ech_config.take(),
            ech_config_path: self.ech_config_path.take(),
            ech_query_server_name: self.ech_query_server_name.take(),
            reality_public_key: self.reality_public_key.take(),
            reality_short_id: self.reality_short_id.take(),
            reality_spider_x: self.reality_spider_x.take(),
            pin_sha256: self.tls_pin_sha256.take(),
            alpn: std::mem::take(&mut self.tls_alpn),
        }
    }

    fn take_transport(&mut self) -> StreamTransportOptions {
        StreamTransportOptions {
            transport: std::mem::take(&mut self.transport),
            ws_path: self.ws_path.take(),
            ws_host: self.ws_host.take(),
            ws_headers: std::mem::take(&mut self.ws_headers),
            grpc_service: self.grpc_service.take(),
            xhttp: self.xhttp.take(),
        }
    }
}

impl FlatNode {
    fn into_node(
        mut self,
        diagnostics: &mut Vec<DetailedDiagnostic>,
        source: &SourceRef,
        setting: &SettingPath,
    ) -> Result<Node, crate::error::DetailedConfigError> {
        self.resolve_aliases()
            .map_err(|error| error.into_detailed(source.clone(), setting.clone()))?;
        if self.protocol == NodeProtocol::WireGuard && self.wg_peers {
            return Err(crate::error::DetailedConfigError::new(
                crate::error::ErrorCategory::Validation,
                "unsupported-wireguard-peers",
                source.clone(),
                setting.clone().field("peers"),
                "flat WireGuard nodes describe exactly one peer through wg_public_key and endpoint fields, not a peers collection",
            ));
        }
        if self.protocol == NodeProtocol::VLess && self.vless_mode != RawVlessMode::Missing {
            return Err(crate::error::DetailedConfigError::new(
                crate::error::ErrorCategory::Validation,
                "removed-vless-mode",
                source.clone(),
                setting.clone().field("vless_mode"),
                "VLESS vless_mode was removed; use packet_encoding and multiplex",
            ));
        }
        if (self.xhttp.is_some()
            || crate::options::vocab::xhttp_stream_transport(&self.transport) == Ok("xhttp"))
            && !matches!(
                self.protocol,
                NodeProtocol::Trojan | NodeProtocol::VMess | NodeProtocol::VLess
            )
        {
            return Err(semantic_error(
                source,
                setting.clone().field("xhttp"),
                "XHTTP options require a stream protocol",
            ));
        }
        self.strip_protocol_incompatible_fields(diagnostics, source, setting);
        if self.protocol == NodeProtocol::VMess {
            self.encryption = crate::options::vocab::vmess_cipher(self.encryption.as_deref())
                .map_err(|_| {
                    semantic_error(
                        source,
                        setting.clone().field("encryption"),
                        "VMess cipher must be auto or aes-128-gcm; aliases must agree",
                    )
                })?
                .map(str::to_owned);
        }
        if let Some(value) = self.network.as_deref()
            && packet_network(value)
                .map_err(|_| {
                    semantic_error(
                        source,
                        setting.clone().field("network"),
                        "packet network must contain only tcp or udp tokens",
                    )
                })?
                .is_none()
        {
            self.network = None;
        }
        if self.protocol == NodeProtocol::VLess
            && optional_flow(self.flow.as_deref())
                .map_err(|_| {
                    semantic_error(
                        source,
                        setting.clone().field("flow"),
                        "VLESS flow must be absent, xtls-rprx-vision, or xtls-rprx-vision-udp443; aliases must agree",
                    )
                })?
                .is_none()
        {
            self.flow = None;
        }
        self.sni = self.sni.take().filter(|value| !value.trim().is_empty());
        let mut flat = self;
        let outbound = match flat.protocol {
            NodeProtocol::SS => OutboundConfig::Shadowsocks(ShadowsocksConfig {
                password: flat.password.take(),
                encryption: flat.encryption.take(),
                plugin: flat.plugin.take(),
                plugin_opts: flat.plugin_opts.take(),
            }),
            NodeProtocol::Trojan => {
                let transport = flat.take_transport();
                let tls = flat.take_tls();
                OutboundConfig::Trojan(TrojanConfig {
                    password: flat.password.take(),
                    network: flat.network.take(),
                    transport,
                    tls,
                })
            }
            NodeProtocol::VMess => {
                let transport = flat.take_transport();
                let tls = flat.take_tls();
                OutboundConfig::Vmess(VmessConfig {
                    udp_over_tcp: flat.udp_over_tcp,
                    uuid: flat.password.take(),
                    encryption: flat.encryption.take(),
                    network: flat.network.take(),
                    transport,
                    tls,
                })
            }
            NodeProtocol::VLess => {
                let transport = flat.take_transport();
                let tls = flat.take_tls();
                OutboundConfig::Vless(VlessConfig {
                    uuid: flat.password.take(),
                    encryption: flat.encryption.take(),
                    udp_encoding: flat.packet_encoding.take().unwrap_or_default(),
                    multiplex: flat.multiplex.take().unwrap_or_default(),
                    flow: flat.flow.take(),
                    network: flat.network.take(),
                    transport,
                    tls,
                })
            }
            NodeProtocol::Socks5 => OutboundConfig::Socks5(Socks5Config {
                username: flat.username.take(),
                password: flat.password.take(),
            }),
            NodeProtocol::Hysteria2 => OutboundConfig::Hysteria2(Hysteria2Config {
                auth: flat.hy2_auth.take(),
                obfs: flat.hy2_obfs.take(),
                up_mbps: flat.hy2_up_mbps,
                down_mbps: flat.hy2_down_mbps,
                port_hopping: flat.hy2_port_hopping.take(),
                hop_interval: flat.hy2_hop_interval,
                init_stream_recv_window: flat.hy2_init_stream_recv_window,
                init_conn_recv_window: flat.hy2_init_conn_recv_window,
                quic: flat.take_quic(),
            }),
            NodeProtocol::Tuic => OutboundConfig::Tuic(TuicConfig {
                uuid: flat.tuic_uuid.take(),
                password: flat.tuic_password.take(),
                congestion: flat.tuic_congestion.take(),
                alpn: flat.tuic_alpn.take(),
                init_stream_recv_window: flat.tuic_init_stream_recv_window,
                init_conn_recv_window: flat.tuic_init_conn_recv_window,
                quic: flat.take_quic(),
            }),
            NodeProtocol::Juicity => OutboundConfig::Juicity(JuicityConfig {
                uuid: flat.juicity_uuid.take(),
                password: flat.juicity_password.take(),
                quic: flat.take_quic(),
            }),
            NodeProtocol::AnyTLS => {
                let tls = flat.take_tls();
                OutboundConfig::AnyTls(AnyTlsConfig {
                    password: flat.anytls_password.take(),
                    network: flat.network.take(),
                    min_idle_session: flat.anytls_min_idle_session,
                    idle_session_check_interval: flat.anytls_idle_session_check_interval,
                    idle_session_timeout: flat.anytls_idle_session_timeout,
                    tls,
                })
            }
            NodeProtocol::WireGuard => {
                let (local_v4, local_v6) =
                    parse_wireguard_addresses(flat.wg_addresses.iter().map(String::as_str))
                        .map_err(|message| {
                            semantic_error(source, setting.clone().field("wg_addresses"), message)
                        })?;
                let mut config = WireGuardConfig {
                    private_key: flat.wg_private_key.take(),
                    public_key: flat.wg_public_key.take(),
                    preshared_key: flat.wg_preshared_key.take(),
                    local_v4,
                    local_v6,
                    mtu: flat.wg_mtu.unwrap_or(1420),
                    persistent_keepalive: flat.wg_keepalive,
                    reserved: flat.wg_reserved,
                    network: flat.network.take(),
                    tcp_congestion_control: flat.wg_tcp_congestion_control.unwrap_or_default(),
                    ..WireGuardConfig::default()
                };
                if let Some(allowed_ips) = flat.wg_allowed_ips.take() {
                    config.allowed_ips = allowed_ips;
                }
                config.normalize();
                OutboundConfig::WireGuard(config)
            }
            NodeProtocol::Direct => OutboundConfig::Direct,
            NodeProtocol::Block => OutboundConfig::Block,
            NodeProtocol::Chain => {
                OutboundConfig::Chain(super::ChainConfig::new(std::mem::take(&mut flat.hops)))
            }
        };
        if !flat.tls_alpn.is_empty() {
            return Err(semantic_error(
                source,
                setting.clone().field("tls_alpn"),
                "TLS ALPN requires a TLS-capable protocol",
            ));
        }
        let mut node = Node {
            id: flat.id,
            name: flat.name,
            address: flat.address,
            host: flat.host,
            port: flat.port,
            outbound,
            mark: flat.mark,
            tags: flat.tags,
            subscription_id: flat.subscription_id,
            group_id: flat.group_id,
            created_at: flat.created_at,
            updated_at: flat.updated_at,
        };
        node.normalize_wireguard();
        node.normalize_stream_transport()
            .map_err(|(field, message)| {
                semantic_error(source, setting.clone().field(field), message)
            })?;
        node.validate_detailed_at(source, setting)?;
        if let Some(config) = node.vless_mut() {
            config.normalize();
        }
        Ok(node)
    }
}

impl<'a> WireOptions<'a> {
    fn set_tls(&mut self, tls: &'a TlsOptions) {
        self.tls = tls.enabled;
        self.sni = tls.sni.as_deref();
        self.tls_alpn = (!tls.alpn.is_empty()).then_some(tls.alpn.as_slice());
        self.skip_cert_verify = tls.skip_cert_verify;
        self.ech_enabled = tls.ech_enabled;
        self.ech_config = tls.ech_config.as_deref();
        self.ech_config_path = tls.ech_config_path.as_deref();
        self.ech_query_server_name = tls.ech_query_server_name.as_deref();
        self.reality_public_key = tls.reality_public_key.as_deref();
        self.reality_short_id = tls.reality_short_id.as_deref();
        self.reality_spider_x = tls.reality_spider_x.as_deref();
        self.tls_pin_sha256 = tls.pin_sha256.as_deref();
    }

    fn set_transport(&mut self, transport: &'a StreamTransportOptions) {
        self.transport = &transport.transport;
        self.ws_path = transport.ws_path.as_deref();
        self.ws_host = transport.ws_host.as_deref();
        self.ws_headers = (!transport.ws_headers.is_empty()).then_some(&transport.ws_headers);
        self.grpc_service = transport.grpc_service.as_deref();
        self.xhttp = transport.xhttp.as_ref();
    }

    fn from_node(node: &'a Node) -> Self {
        let mut wire = Self {
            id: node.id,
            name: &node.name,
            protocol: node.protocol(),
            address: &node.address,
            host: &node.host,
            port: node.port,
            vless_mode: (node.protocol() != NodeProtocol::VLess).then_some("legacy"),
            transport: "tcp",
            mark: node.mark,
            tags: &node.tags,
            subscription_id: node.subscription_id,
            group_id: node.group_id,
            created_at: node.created_at,
            updated_at: node.updated_at,
            ..Self::default()
        };
        match &node.outbound {
            OutboundConfig::Shadowsocks(config) => {
                wire.password = config.password.as_deref();
                wire.encryption = config.encryption.as_deref();
                wire.plugin = config.plugin.as_deref();
                wire.plugin_opts = config.plugin_opts.as_deref();
            }
            OutboundConfig::Trojan(config) => {
                wire.username = config.password.as_deref();
                wire.password = config.password.as_deref();
                wire.network = config.network.as_deref();
                wire.set_transport(&config.transport);
                wire.set_tls(&config.tls);
            }
            OutboundConfig::Vmess(config) => {
                wire.udp_over_tcp = config.udp_over_tcp.then_some(true);
                wire.password = config.uuid.as_deref();
                wire.encryption = config.encryption.as_deref();
                wire.network = config.network.as_deref();
                wire.set_transport(&config.transport);
                wire.set_tls(&config.tls);
            }
            OutboundConfig::Vless(config) => {
                wire.username = config.uuid.as_deref();
                wire.password = config.uuid.as_deref();
                wire.encryption = config.encryption.as_deref();
                wire.packet_encoding = Some(config.udp_encoding);
                wire.multiplex = Some(&config.multiplex);
                wire.flow = config.wire_flow();
                wire.network = config.network.as_deref();
                wire.set_transport(&config.transport);
                wire.set_tls(&config.tls);
            }
            OutboundConfig::Socks5(config) => {
                wire.username = config.username.as_deref();
                wire.password = config.password.as_deref();
            }
            OutboundConfig::Hysteria2(config) => {
                wire.username = config.auth.as_deref();
                wire.password = config.auth.as_deref();
                wire.hy2_auth = config.auth.as_deref();
                wire.hy2_obfs = config.obfs.as_deref();
                wire.hy2_up_mbps = config.up_mbps;
                wire.hy2_down_mbps = config.down_mbps;
                wire.hy2_port_hopping = config.port_hopping.as_deref();
                wire.hy2_hop_interval = config.hop_interval;
                wire.hy2_init_stream_recv_window = config.init_stream_recv_window;
                wire.hy2_init_conn_recv_window = config.init_conn_recv_window;
                wire.hy2_disable_mtu_discovery = config.quic.disable_mtu_discovery.then_some(true);
            }
            OutboundConfig::Tuic(config) => {
                wire.username = config.uuid.as_deref();
                wire.password = config.password.as_deref();
                wire.tuic_uuid = config.uuid.as_deref();
                wire.tuic_password = config.password.as_deref();
                wire.tuic_congestion = config.congestion.as_deref();
                wire.tuic_alpn = config.alpn.as_deref();
                wire.tuic_init_stream_recv_window = config.init_stream_recv_window;
                wire.tuic_init_conn_recv_window = config.init_conn_recv_window;
            }
            OutboundConfig::Juicity(config) => {
                wire.username = config.uuid.as_deref();
                wire.password = config.password.as_deref();
                wire.juicity_uuid = config.uuid.as_deref();
                wire.juicity_password = config.password.as_deref();
            }
            OutboundConfig::AnyTls(config) => {
                wire.username = config.password.as_deref();
                wire.password = config.password.as_deref();
                wire.anytls_password = config.password.as_deref();
                wire.network = config.network.as_deref();
                wire.anytls_min_idle_session = config.min_idle_session;
                wire.anytls_idle_session_check_interval = config.idle_session_check_interval;
                wire.anytls_idle_session_timeout = config.idle_session_timeout;
                wire.set_tls(&config.tls);
            }
            OutboundConfig::WireGuard(config) => {
                wire.wg_private_key = config.private_key.as_ref();
                wire.wg_public_key = config.public_key.as_ref();
                wire.wg_preshared_key = config.preshared_key.as_ref();
                wire.wg_addresses = Some(
                    config
                        .local_v4
                        .map(std::net::IpAddr::V4)
                        .into_iter()
                        .chain(config.local_v6.map(std::net::IpAddr::V6))
                        .collect(),
                );
                wire.wg_mtu = Some(config.mtu);
                wire.wg_keepalive = config.persistent_keepalive;
                wire.wg_reserved = config.reserved;
                wire.wg_allowed_ips = Some(&config.allowed_ips);
                wire.wg_tcp_congestion_control = (!config.tcp_congestion_control.is_default())
                    .then_some(config.tcp_congestion_control);
                wire.network = config.network.as_deref();
            }
            OutboundConfig::Chain(config) => wire.hops = Some(&config.hops),
            OutboundConfig::Direct | OutboundConfig::Block => {}
        }
        if let Some(quic) = node.outbound.quic() {
            wire.quic_mtu = quic.mtu;
            wire.quic_disable_mtu_discovery = quic.disable_mtu_discovery.then_some(true);
            wire.set_tls(&quic.tls);
        }
        wire
    }
}

impl Serialize for Node {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        WireOptions::from_node(self).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Node {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let mut diagnostics = Vec::new();
        let result = NodeSeed {
            diagnostics: &mut diagnostics,
            source: DiagnosticSources::new(None).root(),
            setting: SettingPath::new("nodes"),
        }
        .deserialize(deserializer);
        report_detailed_diagnostics(&diagnostics);
        result
    }
}

/// Data-only serde adapter; the enclosing Config/Node attempt owns terminal reporting.
pub struct NodeSeed<'a> {
    pub diagnostics: &'a mut Vec<DetailedDiagnostic>,
    pub source: SourceRef,
    pub setting: SettingPath,
}

/// Crate-private variant used by the detailed structured loaders. It leaves the
/// decoder error intact until the format-specific owner has captured location
/// metadata and replaced the public error with a redacted terminal.
pub(crate) struct RawNodeSeed<'a> {
    pub diagnostics: &'a mut Vec<DetailedDiagnostic>,
    pub source: SourceRef,
    pub setting: SettingPath,
    pub record_semantic: bool,
}

impl<'de> DeserializeSeed<'de> for NodeSeed<'_> {
    type Value = Node;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Node, D::Error> {
        RawNodeSeed {
            diagnostics: self.diagnostics,
            source: self.source,
            setting: self.setting,
            record_semantic: false,
        }
        .deserialize(deserializer)
        .map_err(|_| D::Error::custom("invalid node fields"))
    }
}

impl<'de> DeserializeSeed<'de> for RawNodeSeed<'_> {
    type Value = Node;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Node, D::Error> {
        let RawNodeSeed {
            diagnostics,
            source,
            setting,
            record_semantic,
        } = self;
        let flat = FlatNode::deserialize(deserializer)?;
        flat.into_node(diagnostics, &source, &setting)
            .map_err(|mut error| {
                if record_semantic {
                    error.diagnostic.entry_index =
                        setting.0.iter().find_map(|segment| match segment {
                            crate::diagnostic::SettingSegment::Index(index) => Some(*index),
                            _ => None,
                        });
                    diagnostics.push(*error.diagnostic);
                }
                D::Error::custom("invalid node fields")
            })
    }
}
