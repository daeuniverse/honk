use super::{ParseFailure, cursor::Segment, diagnostics::ParserDiagnostics, read};
use crate::datapath::{
    BusyPollConfig, CalibrationStatus, DatapathConfig, LanInterface, Migration, PollCalibration,
    PollMode, TcConfig, TcpCongestionControl, TunConfig, XdpConfig, XskMode, canonical_tun_capture,
    default_tun_mtu, default_tun_queues, explicit_interface_name, parse_tun_address4,
    parse_tun_address6,
};
use crate::diagnostic::{SettingPath, Severity};
use crate::error::{DetailedConfigError, ErrorCategory};

fn invalid(message: &str) -> ParseFailure {
    crate::ConfigError::Parse(format!("datapath: {message}")).into()
}

fn invalid_dns_projection(text: read::Text<'_, '_>, message: &'static str) -> ParseFailure {
    let mut diagnostic =
        text.source
            .diagnostic(text.span, Severity::Error, "config-parse", message);
    diagnostic.setting = SettingPath::new("datapath")
        .field("xdp")
        .field("dns_projection");
    diagnostic.terminal = true;
    DetailedConfigError {
        category: ErrorCategory::Parse,
        diagnostic: Box::new(diagnostic),
    }
    .into()
}

pub(super) fn parse_section(
    sections: &[Segment<'_, '_>],
    diagnostics: &mut ParserDiagnostics<'_>,
) -> Result<DatapathConfig, ParseFailure> {
    let mut backend = None;
    let mut blocks = Vec::new();
    let mut removed = None;
    for section in sections {
        let mut children = section.body().into_iter().flatten().peekable();
        if children.peek().is_none() && backend.replace("tc").is_some_and(|old| old != "tc") {
            return Err(invalid("mixed datapath backends"));
        }
        for child in children {
            let text = read::Text::segment(&child);
            let (key, value) = text.kv().map_or((text, None), |(k, v)| (k, Some(v)));
            if let Some(mut migration) = Migration::field(key.raw()) {
                let mut location = key;
                if key.raw() == "host"
                    && let Some(k) = child
                        .body()
                        .into_iter()
                        .flatten()
                        .filter_map(|s| read::Text::segment(&s).kv().map(|(k, _)| k))
                        .find(|k| k.raw() == "xsk_mode")
                {
                    migration = Migration::HOST_XSK;
                    location = k;
                } else if key.raw() == "direct"
                    && value.is_some_and(|v| v.unquote().raw() == "core")
                {
                    migration = Migration::CORE;
                }
                let priority = migration.priority();
                if removed.as_ref().is_none_or(|(p, _, _)| *p < priority) {
                    removed = Some((priority, migration, location));
                }
                continue;
            }
            let name = child.header();
            if !child.is_block() || !matches!(name, "tc" | "xdp" | "tun") {
                return Err(invalid("expected tc, xdp or tun block"));
            }
            if backend.replace(name).is_some_and(|old| old != name) {
                return Err(invalid("mixed datapath backends"));
            }
            blocks.push(child);
        }
    }
    if let Some((_, m, at)) = removed {
        let mut e = m.error(at.source.reference());
        at.source.locate(&mut e.diagnostic, at.span);
        return Err(e.into());
    }
    let children = blocks.iter().flat_map(|b| b.body().into_iter().flatten());
    match backend {
        Some("tun") => Ok(DatapathConfig::Tun(parse_tun(children)?)),
        Some("xdp") => Ok(DatapathConfig::Xdp(parse_xdp(children, diagnostics)?)),
        _ if children.count() == 0 => Ok(DatapathConfig::Tc(TcConfig {})),
        _ => Err(invalid("tc accepts no settings or nested blocks")),
    }
}

fn parse_xdp<'d, 'a: 'd>(
    children: impl Iterator<Item = Segment<'d, 'a>>,
    diagnostics: &mut ParserDiagnostics<'_>,
) -> Result<XdpConfig, ParseFailure> {
    let mut x = XdpConfig::default();
    let mut dns_source = None;
    for child in children {
        if child.is_block() {
            if child.header() != "busy_poll" || x.busy_poll.is_some() {
                return Err(invalid("unknown or duplicate XDP block"));
            }
            x.busy_poll = Some(parse_busy_poll(&child)?);
            continue;
        }
        let (key, value) = read::Text::segment(&child)
            .kv()
            .ok_or_else(|| invalid("expected setting: value"))?;
        let v = value.unquote().raw();
        match key.raw() {
            role @ ("lan" | "wan" | "host") => {
                value.warn_glued_hash(diagnostics);
                for item in value.split(",").map(read::Text::trim) {
                    let raw = item.raw();
                    let optional = role == "lan" && raw.ends_with('?');
                    let name = if optional {
                        let n = raw.len() - 1;
                        if raw[..n].ends_with(char::is_whitespace) {
                            return Err(invalid(
                                "optional '?' must follow the interface name immediately",
                            ));
                        }
                        item.sub(0, n)
                    } else {
                        item
                    }
                    .unquote()
                    .raw();
                    if !explicit_interface_name(name) {
                        return Err(invalid("invalid explicit interface name"));
                    }
                    match role {
                        "lan" => x.lan.push(LanInterface {
                            name: name.into(),
                            optional,
                        }),
                        "wan" => x.wan.push(name.into()),
                        _ => x.host.push(name.into()),
                    }
                }
            }
            "xsk" if x.xsk.is_none() => {
                x.xsk = Some(match v {
                    "auto" => XskMode::Auto,
                    "copy" => XskMode::Copy,
                    "zerocopy" => XskMode::ZeroCopy,
                    _ => return Err(invalid("xsk must be auto, copy or zerocopy")),
                })
            }
            "poll_mode" if x.poll_mode.is_none() => {
                x.poll_mode = Some(match v {
                    "event" => PollMode::Event,
                    "adaptive" => PollMode::Adaptive,
                    _ => return Err(invalid("poll_mode must be event or adaptive")),
                })
            }
            "tcp_congestion_control" if x.tcp_congestion_control.is_none() => {
                x.tcp_congestion_control = Some(
                    TcpCongestionControl::parse_str(v)
                        .ok_or_else(|| invalid("tcp_congestion_control must be cubic or bbr"))?,
                );
            }
            "workers" if x.workers.is_none() => {
                x.workers = Some(match v.as_bytes() {
                    [digit @ b'1'..=b'4'] => digit - b'0',
                    _ => return Err(invalid("workers requires a canonical digit in 1..4")),
                })
            }
            "dns_projection" => {
                if dns_source.replace(key).is_some() {
                    return Err(invalid_dns_projection(
                        key,
                        "duplicate dns_projection setting",
                    ));
                }
                x.dns_projection = Some(v.parse().map_err(|_| {
                    invalid_dns_projection(value, "dns_projection must be true or false")
                })?);
            }
            _ => return Err(invalid("unknown or duplicate XDP setting")),
        }
    }
    if let Some(at) = dns_source {
        x.validate_dns_projection()
            .map_err(|message| invalid_dns_projection(at, message))?;
    }
    x.validate()?;
    Ok(x)
}

fn parse_tun<'d, 'a: 'd>(
    children: impl Iterator<Item = Segment<'d, 'a>>,
) -> Result<TunConfig, ParseFailure> {
    let keys = [
        "name",
        "mtu",
        "address4",
        "address6",
        "table",
        "rule_priority",
        "host_facts",
        "queues",
        "tcp_congestion_control",
    ];
    let mut values = [None; 9];
    let mut capture = None;
    for child in children {
        if let Some(header) = read::block_header(&child) {
            if header.raw() != "capture" {
                return Err(invalid("unknown tun block"));
            }
            if capture.is_some() {
                return Err(invalid("duplicate capture block"));
            }
            let mut prefixes = Vec::new();
            for prefix in child
                .body()
                .ok_or_else(|| invalid("capture requires a nonempty block"))?
            {
                if prefix.is_block() {
                    return Err(invalid("capture does not accept nested blocks"));
                }
                prefixes.push(
                    read::Text::segment(&prefix)
                        .unquote()
                        .raw()
                        .parse()
                        .map_err(|_| invalid("capture entries must be CIDR network prefixes"))?,
                );
            }
            capture = Some(canonical_tun_capture(prefixes)?);
        } else {
            let (key, value) = read::Text::segment(&child)
                .kv()
                .ok_or_else(|| invalid("expected tun setting: value"))?;
            let index = keys
                .iter()
                .position(|name| *name == key.raw())
                .ok_or_else(|| invalid("unknown tun setting"))?;
            if values[index].replace(value.unquote().raw()).is_some() {
                return Err(invalid("duplicate tun setting"));
            }
        }
    }
    let config = TunConfig {
        name: values[0]
            .ok_or_else(|| invalid("tun.name is required"))?
            .to_owned(),
        mtu: values[1]
            .map(|value| value.parse().map_err(|_| invalid("invalid tun MTU")))
            .transpose()?
            .unwrap_or_else(default_tun_mtu),
        queues: values[7]
            .map(|value| {
                if !value.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(invalid("tun.queues must be an unsigned decimal integer"));
                }
                value.parse().map_err(|_| invalid("invalid tun.queues"))
            })
            .transpose()?
            .unwrap_or_else(default_tun_queues),
        host_facts: values[6]
            .map(|value| {
                value
                    .parse()
                    .map_err(|_| invalid("tun.host_facts must be true or false"))
            })
            .transpose()?
            .unwrap_or(false),
        address4: values[2].map(parse_tun_address4).transpose()?,
        address6: values[3].map(parse_tun_address6).transpose()?,
        table: values[4]
            .ok_or_else(|| invalid("tun.table is required"))?
            .parse()
            .map_err(|_| invalid("invalid tun table"))?,
        rule_priority: values[5]
            .ok_or_else(|| invalid("tun.rule_priority is required"))?
            .parse()
            .map_err(|_| invalid("invalid tun rule_priority"))?,
        capture: capture.ok_or_else(|| invalid("tun.capture is required"))?,
        tcp_congestion_control: values[8]
            .map(|value| {
                TcpCongestionControl::parse_str(value)
                    .ok_or_else(|| invalid("tun.tcp_congestion_control must be cubic or bbr"))
            })
            .transpose()?
            .unwrap_or_default(),
    };
    config.validate()?;
    Ok(config)
}

fn integer(value: &str) -> Result<u32, ParseFailure> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid("polling values must be unsigned decimal integers"));
    }
    value
        .parse()
        .map_err(|_| invalid("polling integer overflow"))
}

fn narrow(value: u32) -> Result<u16, ParseFailure> {
    value
        .try_into()
        .map_err(|_| invalid("polling integer exceeds u16"))
}

fn parse_busy_poll(section: &Segment<'_, '_>) -> Result<BusyPollConfig, ParseFailure> {
    let keys = [
        "pps_enter",
        "pps_exit",
        "observation_window_us",
        "enter_windows",
        "exit_windows",
        "max_busy_us",
        "empty_rounds",
        "budget_window_us",
        "budget_us",
    ];
    let mut values = [None; 9];
    let mut calibration = None;
    for child in section
        .body()
        .ok_or_else(|| invalid("expected busy_poll block"))?
    {
        if let Some(header) = read::block_header(&child) {
            if header.raw() != "calibration" {
                return Err(invalid("unknown busy_poll block"));
            }
            if calibration.is_some() {
                return Err(invalid("duplicate calibration block"));
            }
            calibration = Some(parse_calibration(&child)?);
        } else {
            let (key, value) = read::Text::segment(&child)
                .kv()
                .ok_or_else(|| invalid("expected busy_poll setting: value"))?;
            let index = keys
                .iter()
                .position(|name| *name == key.raw())
                .ok_or_else(|| invalid("unknown busy_poll setting"))?;
            if values[index]
                .replace(integer(value.unquote().raw())?)
                .is_some()
            {
                return Err(invalid("duplicate busy_poll setting"));
            }
        }
    }
    let mut required = [0; 9];
    for (target, value) in required.iter_mut().zip(values) {
        *target = value.ok_or_else(|| invalid("all nine busy_poll integers are required"))?;
    }
    let config = BusyPollConfig {
        pps_enter: required[0],
        pps_exit: required[1],
        observation_window_us: required[2],
        enter_windows: narrow(required[3])?,
        exit_windows: narrow(required[4])?,
        max_busy_us: required[5],
        empty_rounds: narrow(required[6])?,
        budget_window_us: required[7],
        budget_us: required[8],
        calibration,
    };
    config.validate()?;
    Ok(config)
}

fn parse_calibration(section: &Segment<'_, '_>) -> Result<PollCalibration, ParseFailure> {
    let keys = [
        "schema",
        "counting_revision",
        "executable_sha256",
        "context_sha256",
        "parameter_sha256",
        "status",
        "evidence_manifest_sha256",
    ];
    let mut values = [None; 7];
    for child in section
        .body()
        .ok_or_else(|| invalid("expected calibration block"))?
    {
        if child.is_block() || child.body().is_some() {
            return Err(invalid("calibration does not accept nested blocks"));
        }
        let (key, value) = read::Text::segment(&child)
            .kv()
            .ok_or_else(|| invalid("expected calibration setting: value"))?;
        let index = keys
            .iter()
            .position(|name| *name == key.raw())
            .ok_or_else(|| invalid("unknown calibration setting"))?;
        if values[index].replace(value.unquote().raw()).is_some() {
            return Err(invalid("duplicate calibration setting"));
        }
    }
    let mut required = [""; 7];
    for (target, value) in required.iter_mut().zip(values) {
        *target = value.ok_or_else(|| invalid("all calibration fields are required"))?;
    }
    let config = PollCalibration {
        schema: narrow(integer(required[0])?)?,
        counting_revision: integer(required[1])?,
        executable_sha256: required[2].to_owned(),
        context_sha256: required[3].to_owned(),
        parameter_sha256: required[4].to_owned(),
        status: match required[5] {
            "candidate" => CalibrationStatus::Candidate,
            "qualified" => CalibrationStatus::Qualified,
            _ => return Err(invalid("calibration status must be candidate or qualified")),
        },
        evidence_manifest_sha256: required[6].to_owned(),
    };
    config.validate()?;
    Ok(config)
}
