use std::net::{Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer, ser::SerializeMap};

/// Maximum physical XDP workers; standalone TUN has a separate queue limit.
pub const MAX_XDP_WORKERS: u8 = 4;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum XskMode {
    Auto,
    Copy,
    #[default]
    ZeroCopy,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PollMode {
    Event,
    #[default]
    Adaptive,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TcpCongestionControl {
    #[default]
    Cubic,
    Bbr,
}

impl TcpCongestionControl {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cubic => "cubic",
            Self::Bbr => "bbr",
        }
    }

    pub(crate) fn is_default(&self) -> bool {
        matches!(self, Self::Cubic)
    }

    pub fn parse_str(value: &str) -> Option<Self> {
        match value {
            "cubic" => Some(Self::Cubic),
            "bbr" => Some(Self::Bbr),
            _ => None,
        }
    }

    pub fn parse_ignore_ascii_case(value: &str) -> Option<Self> {
        if value.eq_ignore_ascii_case("cubic") {
            Some(Self::Cubic)
        } else if value.eq_ignore_ascii_case("bbr") {
            Some(Self::Bbr)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CalibrationStatus {
    Candidate,
    Qualified,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PollCalibration {
    pub schema: u16,
    pub counting_revision: u32,
    pub executable_sha256: String,
    pub context_sha256: String,
    pub parameter_sha256: String,
    pub status: CalibrationStatus,
    pub evidence_manifest_sha256: String,
}

impl PollCalibration {
    pub fn validate(&self) -> Result<(), crate::ConfigError> {
        if self.schema == 0 || self.counting_revision == 0 {
            return Err(crate::ConfigError::Parse(
                "datapath.xdp.busy_poll.calibration: revisions must be positive".into(),
            ));
        }
        for digest in [
            &self.executable_sha256,
            &self.context_sha256,
            &self.parameter_sha256,
            &self.evidence_manifest_sha256,
        ] {
            if digest.len() != 64
                || !digest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            {
                return Err(crate::ConfigError::Parse(
                    "datapath.xdp.busy_poll.calibration: digests require 64 lowercase hex characters"
                        .into(),
                ));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BusyPollConfig {
    pub pps_enter: u32,
    pub pps_exit: u32,
    pub observation_window_us: u32,
    pub enter_windows: u16,
    pub exit_windows: u16,
    pub max_busy_us: u32,
    pub empty_rounds: u16,
    pub budget_window_us: u32,
    pub budget_us: u32,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub calibration: Option<PollCalibration>,
}

impl BusyPollConfig {
    pub fn validate(&self) -> Result<(), crate::ConfigError> {
        let invalid =
            || crate::ConfigError::Parse("datapath.xdp.busy_poll: invalid polling bounds".into());
        if self.pps_enter == 0
            || self.pps_exit >= self.pps_enter
            || !(1..=60_000_000).contains(&self.observation_window_us)
            || self.enter_windows < 2
            || self.exit_windows == 0
            || self.empty_rounds == 0
            || !(1..=1_000).contains(&self.max_busy_us)
            || !(1..=60_000_000).contains(&self.budget_window_us)
            || self.budget_us == 0
            || self.budget_us >= self.budget_window_us
            || self.max_busy_us > self.budget_us
        {
            return Err(invalid());
        }
        let window_ns = u64::from(self.observation_window_us)
            .checked_mul(1_000)
            .ok_or_else(invalid)?;
        for dwell in [self.enter_windows, self.exit_windows] {
            window_ns
                .checked_mul(u64::from(dwell))
                .ok_or_else(invalid)?;
        }
        for threshold in [self.pps_enter, self.pps_exit] {
            u128::from(window_ns)
                .checked_mul(u128::from(threshold))
                .ok_or_else(invalid)?;
        }
        for micros in [self.max_busy_us, self.budget_window_us, self.budget_us] {
            u64::from(micros).checked_mul(1_000).ok_or_else(invalid)?;
        }
        if let Some(calibration) = &self.calibration {
            calibration.validate()?;
        }
        Ok(())
    }
}

// Omission is optional; explicit null must not erase a backend-specific claim.
pub(crate) fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

pub const MAX_L3_LANS: usize = 8;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcConfig {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LanInterface {
    pub name: String,
    pub optional: bool,
}

impl Serialize for LanInterface {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.optional {
            serializer.collect_str(&format_args!("{}?", self.name))
        } else {
            serializer.serialize_str(&self.name)
        }
    }
}

impl<'de> Deserialize<'de> for LanInterface {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut name = String::deserialize(d)?;
        let optional = name.ends_with('?');
        if optional {
            name.pop();
        }
        if !explicit_interface_name(&name) {
            return Err(serde::de::Error::custom("invalid LAN interface name"));
        }
        Ok(Self { name, optional })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct XdpConfig {
    pub lan: Vec<LanInterface>,
    pub wan: Vec<String>,
    pub host: Vec<String>,
    #[serde(deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub xsk: Option<XskMode>,
    #[serde(deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub workers: Option<u8>,
    #[serde(deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub dns_projection: Option<bool>,
    #[serde(deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub poll_mode: Option<PollMode>,
    #[serde(deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub busy_poll: Option<BusyPollConfig>,
    #[serde(deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    pub tcp_congestion_control: Option<TcpCongestionControl>,
}

pub const MAX_TUN_QUEUES: u8 = 8;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunConfig {
    pub name: String,
    #[serde(default = "default_tun_mtu")]
    pub mtu: u16,
    #[serde(default = "default_tun_queues")]
    pub queues: u8,
    #[serde(default)]
    pub host_facts: bool,
    #[serde(
        default,
        serialize_with = "serialize_address4",
        deserialize_with = "deserialize_address4"
    )]
    pub address4: Option<Ipv4Addr>,
    #[serde(
        default,
        serialize_with = "serialize_address6",
        deserialize_with = "deserialize_address6"
    )]
    pub address6: Option<Ipv6Addr>,
    pub table: u32,
    pub rule_priority: u32,
    #[serde(deserialize_with = "deserialize_capture")]
    pub capture: Vec<IpNet>,
    #[serde(default, skip_serializing_if = "TcpCongestionControl::is_default")]
    pub tcp_congestion_control: TcpCongestionControl,
}

pub(crate) fn default_tun_mtu() -> u16 {
    1500
}

pub(crate) fn default_tun_queues() -> u8 {
    1
}

fn invalid_tun(message: &str) -> crate::ConfigError {
    crate::ConfigError::Parse(format!("datapath.tun: {message}"))
}

pub(crate) fn parse_tun_address4(value: &str) -> Result<Ipv4Addr, crate::ConfigError> {
    value
        .strip_suffix("/32")
        .and_then(|address| address.parse().ok())
        .ok_or_else(|| invalid_tun("address4 must be an IPv4 host address with /32"))
}

pub(crate) fn parse_tun_address6(value: &str) -> Result<Ipv6Addr, crate::ConfigError> {
    value
        .strip_suffix("/128")
        .and_then(|address| address.parse().ok())
        .ok_or_else(|| invalid_tun("address6 must be an IPv6 host address with /128"))
}

fn serialize_address4<S: Serializer>(
    address: &Option<Ipv4Addr>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    address.map(Ipv4Net::from).serialize(serializer)
}

fn serialize_address6<S: Serializer>(
    address: &Option<Ipv6Addr>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    address.map(Ipv6Net::from).serialize(serializer)
}

fn deserialize_address4<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Ipv4Addr>, D::Error> {
    Option::<String>::deserialize(deserializer)?
        .map(|value| parse_tun_address4(&value).map_err(serde::de::Error::custom))
        .transpose()
}

fn deserialize_address6<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Ipv6Addr>, D::Error> {
    Option::<String>::deserialize(deserializer)?
        .map(|value| parse_tun_address6(&value).map_err(serde::de::Error::custom))
        .transpose()
}

pub(crate) fn canonical_tun_capture(
    mut capture: Vec<IpNet>,
) -> Result<Vec<IpNet>, crate::ConfigError> {
    if capture.is_empty() || capture.len() > 64 {
        return Err(invalid_tun("capture requires between one and 64 prefixes"));
    }
    if capture.iter().any(|prefix| *prefix != prefix.trunc()) {
        return Err(invalid_tun("capture prefixes must not contain host bits"));
    }
    capture.sort_unstable();
    capture.dedup();
    Ok(capture)
}

fn deserialize_capture<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<IpNet>, D::Error> {
    canonical_tun_capture(Vec::<IpNet>::deserialize(deserializer)?)
        .map_err(serde::de::Error::custom)
}

pub(crate) fn explicit_interface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() < 16
        && !name.eq_ignore_ascii_case("auto")
        && !matches!(name, "." | ".." | "lo")
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

impl TunConfig {
    pub fn validate(&self) -> Result<(), crate::ConfigError> {
        if !explicit_interface_name(&self.name) {
            return Err(invalid_tun(
                "name must be an explicit 1..15 byte interface name",
            ));
        }
        if self.mtu < 1280 {
            return Err(invalid_tun("mtu must be between 1280 and 65535"));
        }
        if !(1..=MAX_TUN_QUEUES).contains(&self.queues) {
            return Err(invalid_tun(&format!(
                "queues must be between 1 and {MAX_TUN_QUEUES}"
            )));
        }
        if self.host_facts && self.queues != 1 {
            return Err(invalid_tun("host_facts requires queues: 1"));
        }
        if self.address4.is_none() && self.address6.is_none() {
            return Err(invalid_tun("at least one local address is required"));
        }
        if self.address4.is_some_and(|address| {
            address.is_unspecified()
                || address.is_multicast()
                || address.is_broadcast()
                || address.is_link_local()
        }) || self.address6.is_some_and(|address| {
            address.is_unspecified()
                || address.is_multicast()
                || address.is_unicast_link_local()
                || address.to_ipv4_mapped().is_some()
        }) {
            return Err(invalid_tun(
                "local addresses must be unicast, non-link-local host addresses",
            ));
        }
        if self.table == 0 || self.table == u32::MAX || (253..=255).contains(&self.table) {
            return Err(invalid_tun(
                "table must be 1..=4294967294 excluding 253..=255",
            ));
        }
        if self.rule_priority == 0
            || self
                .rule_priority
                .checked_add(4)
                .is_none_or(|last| last >= 32766)
        {
            return Err(invalid_tun(
                "rule_priority must reserve five priorities below 32766",
            ));
        }
        if self.capture.is_empty() || self.capture.len() > 64 {
            return Err(invalid_tun("capture requires between one and 64 prefixes"));
        }
        if self.capture.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(invalid_tun(
                "capture prefixes must be sorted and nonrepeating",
            ));
        }
        for (index, prefix) in self.capture.iter().enumerate() {
            if *prefix != prefix.trunc() {
                return Err(invalid_tun("capture prefixes must not contain host bits"));
            }
            if match prefix {
                IpNet::V4(_) => self.address4.is_none(),
                IpNet::V6(_) => self.address6.is_none(),
            } {
                return Err(invalid_tun(
                    "capture prefix family requires a local address",
                ));
            }
            if self.capture[..index]
                .iter()
                .any(|earlier| earlier.contains(prefix) || prefix.contains(earlier))
            {
                return Err(invalid_tun("capture prefixes must not contain one another"));
            }
        }
        Ok(())
    }
}

pub(crate) const REMOVED_HOST_XSK_MODE_CODE: &str = "removed-host-xsk-mode";
pub(crate) const REMOVED_DATAPATH_CODE: &str = "removed-datapath-setting";

#[derive(Clone, Copy)]
pub(crate) struct Migration {
    pub key: &'static str,
    pub message: &'static str,
}

const MIGRATIONS: &[(&str, &str)] = &[
    (
        "backend",
        "replace datapath.backend with a tc, xdp or tun block",
    ),
    (
        "direct",
        "remove datapath.direct; packet backends use Endpoint",
    ),
    (
        "interface",
        "replace datapath.interface with datapath.xdp.lan and datapath.xdp.wan",
    ),
    (
        "interfaces",
        "replace datapath.interfaces with datapath.xdp.lan and datapath.xdp.wan",
    ),
    (
        "host",
        "replace datapath.host.interface with datapath.xdp.host",
    ),
    ("xsk_mode", "move datapath.xsk_mode to datapath.xdp.xsk"),
    ("workers", "move datapath.workers to datapath.xdp.workers"),
    (
        "dns_projection",
        "move datapath.dns_projection to datapath.xdp.dns_projection",
    ),
    (
        "poll_mode",
        "move datapath.poll_mode to datapath.xdp.poll_mode",
    ),
    (
        "busy_poll",
        "move datapath.busy_poll to datapath.xdp.busy_poll",
    ),
    (
        "firewall",
        "remove datapath.firewall; see doc/migration/en/xdp-core.md",
    ),
    (
        "nat",
        "remove datapath.nat; see doc/migration/en/xdp-core.md",
    ),
];

impl Migration {
    pub(crate) const HOST_XSK: Self = Self {
        key: "host.xsk_mode",
        message: "delete datapath.host.xsk_mode / 请删除 datapath.host.xsk_mode. See doc/migration/en/gateway-host.md / 参见 doc/migration/zh/gateway-host.md",
    };
    pub(crate) const CORE: Self = Self {
        key: "direct",
        message: "datapath.direct: core was removed; see doc/migration/en/xdp-core.md",
    };
    pub(crate) fn priority(self) -> u8 {
        if self.key == Self::HOST_XSK.key {
            2
        } else if self.message == Self::CORE.message {
            1
        } else {
            0
        }
    }

    pub(crate) fn field(key: &str) -> Option<Self> {
        MIGRATIONS
            .iter()
            .find(|(k, _)| *k == key)
            .map(|&(key, message)| Self { key, message })
    }

    pub(crate) fn error(
        self,
        source: crate::diagnostic::SourceRef,
    ) -> crate::error::DetailedConfigError {
        let host = self.key == Self::HOST_XSK.key;
        let path = crate::diagnostic::SettingPath::new("datapath");
        crate::error::DetailedConfigError::new(
            crate::error::ErrorCategory::Parse,
            if host {
                REMOVED_HOST_XSK_MODE_CODE
            } else {
                REMOVED_DATAPATH_CODE
            },
            source,
            if host {
                path.field("host").field("xsk_mode")
            } else {
                path.field(self.key)
            },
            self.message,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DatapathConfig {
    Tc(TcConfig),
    Xdp(XdpConfig),
    Tun(TunConfig),
}

impl Serialize for DatapathConfig {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut m = s.serialize_map(Some(1))?;
        match self {
            Self::Tc(tc) => m.serialize_entry("tc", tc)?,
            Self::Xdp(x) => m.serialize_entry("xdp", x)?,
            Self::Tun(t) => m.serialize_entry("tun", t)?,
        }
        m.end()
    }
}

enum LegacyProbe {
    HasXskModeKey,
    IsXskModeKey,
    IsCoreScalar,
}

impl<'de> DeserializeSeed<'de> for LegacyProbe {
    type Value = bool;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<bool, D::Error> {
        d.deserialize_any(self)
    }
}

macro_rules! ignore_visits {
    ($($method:ident($($arg:ident: $ty:ty)?)),*) => {$(
        fn $method<E: de::Error>(self, $($arg: $ty)?) -> Result<bool, E> {
            IgnoredAny.$method($($arg)?).map(|_| false)
        }
    )*};
    ($($method:ident: $bound:ident),*) => {$(
        fn $method<A: de::$bound<'de>>(self, value: A) -> Result<bool, A::Error> {
            IgnoredAny.$method(value).map(|_| false)
        }
    )*};
}

impl<'de> Visitor<'de> for LegacyProbe {
    type Value = bool;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a legacy datapath value")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<bool, A::Error> {
        if !matches!(self, Self::HasXskModeKey) {
            return IgnoredAny.visit_map(map).map(|_| false);
        }
        let mut found = false;
        while let Some(matches) = map.next_key_seed(Self::IsXskModeKey)? {
            found |= matches;
            map.next_value::<IgnoredAny>()?;
        }
        Ok(found)
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<bool, E> {
        match self {
            Self::IsCoreScalar => Ok(value == "core"),
            Self::IsXskModeKey => Ok(value == "xsk_mode"),
            Self::HasXskModeKey => IgnoredAny.visit_str(value).map(|_| false),
        }
    }

    ignore_visits!(
        visit_bool(v: bool),
        visit_i64(v: i64),
        visit_i128(v: i128),
        visit_u64(v: u64),
        visit_u128(v: u128),
        visit_f64(v: f64),
        visit_bytes(v: &[u8]),
        visit_unit(),
        visit_none()
    );
    ignore_visits!(visit_seq: SeqAccess, visit_enum: EnumAccess, visit_some: Deserializer, visit_newtype_struct: Deserializer);
}

pub(crate) struct DecodedDatapath(pub Result<DatapathConfig, Migration>);

impl<'de> Deserialize<'de> for DecodedDatapath {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Blocks;
        impl<'de> serde::de::Visitor<'de> for Blocks {
            type Value = DecodedDatapath;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("exactly one tc, xdp or tun block")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                use serde::de::Error as _;
                let mut block = None;
                let mut removed = None;
                while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                    if let Some(migration) = Migration::field(&key) {
                        // Read old payloads only to select a more specific, value-redacted migration.
                        let special = match key.as_ref() {
                            "host" => map
                                .next_value_seed(LegacyProbe::HasXskModeKey)?
                                .then_some(Migration::HOST_XSK),
                            "direct" => map
                                .next_value_seed(LegacyProbe::IsCoreScalar)?
                                .then_some(Migration::CORE),
                            _ => {
                                map.next_value::<IgnoredAny>()?;
                                None
                            }
                        };
                        let m = special.unwrap_or(migration);
                        if removed.is_none_or(|prev: Migration| prev.priority() < m.priority()) {
                            removed = Some(m);
                        }
                        continue;
                    }
                    if block.is_some() {
                        return Err(A::Error::custom("duplicate or mixed datapath backend"));
                    }
                    block = Some(match key.as_ref() {
                        "tc" => DatapathConfig::Tc(
                            map.next_value::<Option<_>>()?
                                .ok_or_else(|| A::Error::custom("expected tc block"))?,
                        ),
                        "xdp" => DatapathConfig::Xdp(
                            map.next_value::<Option<_>>()?
                                .ok_or_else(|| A::Error::custom("expected xdp block"))?,
                        ),
                        "tun" => DatapathConfig::Tun(
                            map.next_value::<Option<_>>()?
                                .ok_or_else(|| A::Error::custom("expected tun block"))?,
                        ),
                        _ => return Err(A::Error::custom("unknown datapath backend")),
                    });
                }
                Ok(DecodedDatapath(match removed {
                    Some(m) => Err(m),
                    None => Ok(block.ok_or_else(|| A::Error::custom("expected datapath backend"))?),
                }))
            }
        }
        d.deserialize_map(Blocks)
    }
}

impl<'de> Deserialize<'de> for DatapathConfig {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        DecodedDatapath::deserialize(d)?
            .0
            .map_err(|m| serde::de::Error::custom(m.message))
    }
}

impl DatapathConfig {
    pub fn xdp(&self) -> Option<&XdpConfig> {
        if let Self::Xdp(x) = self {
            Some(x)
        } else {
            None
        }
    }

    pub fn tun(&self) -> Option<&TunConfig> {
        if let Self::Tun(t) = self {
            Some(t)
        } else {
            None
        }
    }

    pub fn xdp_mut(&mut self) -> Option<&mut XdpConfig> {
        if let Self::Xdp(x) = self {
            Some(x)
        } else {
            None
        }
    }

    pub fn tun_mut(&mut self) -> Option<&mut TunConfig> {
        if let Self::Tun(t) = self {
            Some(t)
        } else {
            None
        }
    }

    pub fn validate(&self) -> Result<(), crate::ConfigError> {
        match self {
            Self::Tc(_) => Ok(()),
            Self::Xdp(x) => x.validate(),
            Self::Tun(t) => t.validate(),
        }
    }

    pub fn same_device_setup(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Xdp(a), Self::Xdp(b)) => a.same_device_setup(b),
            _ => self == other,
        }
    }
}

impl XdpConfig {
    pub fn validate(&self) -> Result<(), crate::ConfigError> {
        let invalid = |message: &str| crate::ConfigError::Parse(format!("datapath.xdp: {message}"));
        let optional = self.lan.iter().filter(|l| l.optional).count();
        let candidates = self.lan.len() - optional + self.wan.len();
        if self.lan.is_empty() && self.wan.is_empty() && self.host.is_empty() {
            return Err(invalid("at least one interface is required"));
        }
        if self.wan.len() > 16
            || self.lan.len() + self.wan.len() > 24
            || optional > MAX_L3_LANS
            || self.host.len() > 4
        {
            return Err(invalid("interface capacity exceeded"));
        }
        if !(1..=MAX_XDP_WORKERS).contains(&self.effective_workers())
            || (optional != 0 || self.effective_workers() > 1) && candidates == 0
        {
            return Err(invalid(
                "optional LANs and multiple workers require a physical candidate; workers must be 1..4",
            ));
        }
        let names = || {
            self.lan
                .iter()
                .map(|l| l.name.as_str())
                .chain(self.wan.iter().chain(&self.host).map(String::as_str))
        };
        for (i, name) in names().enumerate() {
            if !explicit_interface_name(name) || names().take(i).any(|n| n == name) {
                return Err(invalid("interfaces must have unique, explicit names"));
            }
        }
        self.validate_dns_projection().map_err(invalid)?;
        if let Some(busy) = &self.busy_poll {
            busy.validate()?;
        }
        Ok(())
    }

    pub(crate) fn validate_dns_projection(&self) -> Result<(), &'static str> {
        if self.dns_projection.is_some() && !self.supports_dns_projection() {
            Err("dns_projection requires a LAN or Host interface")
        } else {
            Ok(())
        }
    }

    pub fn supports_dns_projection(&self) -> bool {
        !self.lan.is_empty() || !self.host.is_empty()
    }

    pub fn effective_dns_projection(&self) -> bool {
        self.dns_projection.unwrap_or(true) && self.supports_dns_projection()
    }

    pub fn effective_workers(&self) -> u8 {
        self.workers.unwrap_or(1)
    }

    pub fn effective_xsk(&self) -> XskMode {
        self.xsk.unwrap_or_default()
    }

    pub fn effective_poll_mode(&self) -> PollMode {
        self.poll_mode.unwrap_or_default()
    }

    pub fn effective_tcp_congestion_control(&self) -> TcpCongestionControl {
        self.tcp_congestion_control.unwrap_or_default()
    }

    pub fn same_device_setup(&self, b: &Self) -> bool {
        self.lan == b.lan
            && self.wan == b.wan
            && self.host == b.host
            && self.effective_xsk() == b.effective_xsk()
            && self.effective_workers() == b.effective_workers()
            && self.effective_dns_projection() == b.effective_dns_projection()
            && self.effective_tcp_congestion_control() == b.effective_tcp_congestion_control()
    }
}
