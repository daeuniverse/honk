use honk_config::{
    Config,
    datapath::Backend,
    diagnostic::{SettingPath, SourceRef},
    error::{DetailedConfigError, ErrorCategory},
};

/// Configuration authority of one externally supplied bare-IP TUN FD. No SO_MARK, capture route or process identity is claimed.
pub fn validate_embedded_tun_config(
    config: &Config,
    source: &SourceRef,
) -> Result<(), DetailedConfigError> {
    let refuse = |path, message| {
        DetailedConfigError::new(
            ErrorCategory::Validation,
            "unsupported-embedded-tun-setting",
            source.clone(),
            path,
            message,
        )
    };
    if let Some(dp) = &config.datapath {
        if dp.backend != Backend::Tun {
            return Err(refuse(
                SettingPath::new("datapath").field("backend"),
                "embedded capture requires a bare TUN",
            ));
        }
        if let Some(tun) = &dp.tun {
            if tun.host_facts {
                return Err(refuse(
                    SettingPath::new("datapath")
                        .field("tun")
                        .field("host_facts"),
                    "bare TUN does not supply authenticated Host facts",
                ));
            }
            if tun.queues != 1 {
                return Err(refuse(
                    SettingPath::new("datapath").field("tun").field("queues"),
                    "bare TUN accepts one queue",
                ));
            }
        }
    }
    for (present, k, message) in [
        (
            config.global.nfqueue_enable,
            "nfqueue_enable",
            "bare TUN cannot own an NFQUEUE",
        ),
        (
            !config.global.lan_interface.is_empty(),
            "lan_interface",
            "bare TUN cannot capture a LAN interface",
        ),
        (
            !config.global.wan_interface.is_empty(),
            "wan_interface",
            "bare TUN cannot capture a WAN interface",
        ),
    ] {
        if present {
            return Err(refuse(SettingPath::new("global").field(k), message));
        }
    }
    if config.routing.default_mark.unwrap_or(0) != 0 {
        return Err(refuse(
            SettingPath::new("routing").field("default_mark"),
            "bare TUN does not preserve routing marks",
        ));
    }
    for (i, rule) in config.routing.rules.iter().enumerate() {
        let path = || SettingPath::new("routing").field("rules").index(i + 1);
        if rule.mark.unwrap_or(0) != 0 {
            return Err(refuse(
                path().field("mark"),
                "bare TUN does not preserve routing marks",
            ));
        }
        for (negated, process, mac) in [
            (false, &rule.condition.process_name, &rule.condition.mac),
            (
                true,
                &rule.condition.not.process_name,
                &rule.condition.not.mac,
            ),
        ] {
            if !process.is_empty() || !mac.is_empty() {
                let p = if negated { path().field("not") } else { path() };
                return Err(refuse(
                    p.field(if !process.is_empty() {
                        "process_name"
                    } else {
                        "mac"
                    }),
                    "bare TUN has no process or link-layer identity",
                ));
            }
        }
    }
    Ok(())
}
