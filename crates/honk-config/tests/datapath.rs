use honk_config::{
    Config,
    datapath::{Backend, DirectProfile, InterfaceRole, XskMode},
};

#[test]
fn explicit_xdp_profile_and_zone_survive_both_adapters() {
    let config = honk_config::parser::parse_dae_config(
        r#"
        datapath {
            backend: xdp
            direct: endpoint
            interface {
                lan0: lan
                wan0: wan
            }
        }
        routing { fallback: direct }
    "#,
    )
    .unwrap();
    let datapath = config.datapath.as_ref().unwrap();
    assert_eq!(datapath.backend, Backend::Xdp);
    assert_eq!(datapath.direct, Some(DirectProfile::Endpoint));
    assert_eq!(datapath.interfaces[0].role, InterfaceRole::Lan);
    assert_eq!(datapath.interfaces[1].role, InterfaceRole::Wan);
    let decoded: Config = serde_json::from_str(&serde_json::to_string(&config).unwrap()).unwrap();
    assert_eq!(decoded.datapath, config.datapath);
    assert!(Config::default().datapath.is_none());
}

#[test]
fn bond_interface_with_auto_round_trips_and_requires_restart() {
    let source = "datapath {\n backend: xdp\n direct: endpoint\n xsk_mode: auto\n interface { bond0: lan }\n}";
    let config = honk_config::parser::parse_dae_config(source).unwrap();
    let datapath = config.datapath.as_ref().unwrap();
    assert_eq!(datapath.effective_xsk_mode(), XskMode::Auto);
    assert_eq!(datapath.interfaces[0].name, "bond0");
    let decoded: Config = serde_json::from_str(&serde_json::to_string(&config).unwrap()).unwrap();
    assert_eq!(decoded.datapath, config.datapath);
    let mut changed = datapath.clone();
    changed.xsk_mode = Some(XskMode::ZeroCopy);
    assert!(!datapath.same_device_setup(&changed));
}

#[test]
fn dns_projection_is_strict_and_compares_effective_restart_identity() {
    use honk_config::parser::parse_dae_config;
    for (settings, supported) in [
        (
            "backend: xdp\ndirect: endpoint\ninterface { lan0: lan }",
            true,
        ),
        (
            "backend: xdp\ndirect: endpoint\ninterface {\nlan0: lan\nwan0: wan\n}\nhost {\ninterface { host0 }\n}",
            true,
        ),
        ("backend: tc", false),
        (
            "backend: tun\ndirect: endpoint\ntun {\nname: honk0\naddress4: 198.18.0.1/32\ntable: 202\nrule_priority: 10000\ncapture { 0.0.0.0/0 }\n}",
            false,
        ),
        (
            "backend: xdp\ndirect: endpoint\ninterface { wan0: wan }",
            false,
        ),
        (
            "backend: xdp\ndirect: endpoint\ninterface { wan0: wan\nwg0: l3_lan }",
            true,
        ),
        (
            "backend: xdp\ndirect: endpoint\nhost {\ninterface { host0 }\n}",
            true,
        ),
    ] {
        let source = |claim: &str| format!("datapath {{\n{settings}\n{claim}\n}}");
        let config = parse_dae_config(&source("")).unwrap();
        let omitted = config.datapath.as_ref().unwrap();
        assert_eq!(omitted.dns_projection, None);
        assert_eq!(omitted.effective_dns_projection(), supported, "{settings}");
        let serialized = serde_json::to_value(&config).unwrap();
        assert!(serialized["datapath"].get("dns_projection").is_none());
        let round_trip = Config::from_json_str(&serialized.to_string()).unwrap();
        round_trip.validate().unwrap();
        assert_eq!(round_trip.datapath, config.datapath);

        for enabled in [true, false] {
            let mut structured = serialized.clone();
            structured["datapath"]["dns_projection"] = enabled.into();
            let decoded = Config::from_json_str(&structured.to_string()).unwrap();
            let dae = parse_dae_config(&source(&format!("dns_projection: {enabled}")));
            assert_eq!(dae.is_ok(), supported, "{settings}");
            assert_eq!(decoded.validate().is_ok(), supported, "{settings}");
            let configured = decoded.datapath.as_ref().unwrap();
            assert_eq!(configured.dns_projection, Some(enabled));
            assert_eq!(configured.effective_dns_projection(), supported && enabled);
            if supported {
                assert_eq!(dae.unwrap().datapath, decoded.datapath);
                assert_eq!(omitted.same_device_setup(configured), enabled);
                assert_eq!(configured.same_device_setup(omitted), enabled);
                assert_eq!(
                    serde_json::to_value(configured).unwrap()["dns_projection"],
                    enabled
                );
            }
        }
        assert!(parse_dae_config(&source("dns_projection: null")).is_err());
        let mut with_null = serialized;
        with_null["datapath"]["dns_projection"] = serde_json::Value::Null;
        assert!(Config::from_json_str(&with_null.to_string()).is_err());
    }
    assert!(
        Config::from_json_str(
            r#"{"datapath":{"backend":"xdp","direct":"endpoint","interfaces":[{"name":"lan0","role":"lan"}],"dns_projection":true,"dns_projection":false}}"#,
        )
        .is_err()
    );
}

#[test]
fn dns_projection_rejections_point_to_the_included_claim() {
    use honk_config::parser::parse_dae_config_file_with_detailed_diagnostics;

    let directory = tempfile::tempdir().unwrap();
    let entry = directory.path().join("main.dae");
    let child = directory.path().join("child.dae");
    std::fs::write(&child, "datapath {\n dns_projection: false\n}").unwrap();
    for settings in [
        "backend: xdp\ndirect: endpoint\ninterface { lan0: lan }\ndns_projection: true",
        "backend: xdp\ndirect: endpoint\ninterface { wan0: wan }",
    ] {
        std::fs::write(
            &entry,
            format!("include {{ child.dae }}\ndatapath {{\n{settings}\n}}"),
        )
        .unwrap();
        let error =
            parse_dae_config_file_with_detailed_diagnostics(&entry, &mut Vec::new()).unwrap_err();
        let diagnostic = error.diagnostic;
        assert_eq!(diagnostic.setting.to_string(), "datapath.dns_projection");
        assert_eq!(diagnostic.line, Some(2));
        let sources = diagnostic.source.sources().metadata();
        assert_eq!(
            sources[diagnostic.source.index()].path.as_deref(),
            Some(child.canonicalize().unwrap().as_path())
        );
    }
}

#[test]
fn workers_are_strict_xdp_presence_and_restart_identity() {
    let source = |setting: &str| {
        format!(
            "datapath {{ backend: xdp\n direct: endpoint\n {setting}\n interface {{ dut0: lan }} }}"
        )
    };
    let parse = |setting: &str| {
        honk_config::parser::parse_dae_config(&source(setting))
            .unwrap()
            .datapath
            .unwrap()
    };
    let omitted = parse("");
    assert_eq!(omitted.effective_workers(), 1);
    assert!(omitted.same_device_setup(&parse("workers: 1")));
    assert!(!omitted.same_device_setup(&parse("workers: 2")));
    let two = parse("workers: 2");
    let encoded = serde_json::to_string(&two).unwrap();
    let decoded: honk_config::datapath::DatapathConfig = serde_json::from_str(&encoded).unwrap();
    assert_eq!(decoded.workers, Some(2));
    decoded.validate().unwrap();
    for setting in [
        "workers: 0",
        "workers: 5",
        "workers: 8",
        "workers: +1",
        "workers: 01",
        "workers: null",
        "workers: 1\n workers: 2",
    ] {
        assert!(
            honk_config::parser::parse_dae_config(&source(setting)).is_err(),
            "{setting}"
        );
    }
    assert!(
        honk_config::parser::parse_dae_config(&format!(
            "{}\n datapath {{ workers: 2 }}",
            source("workers: 1")
        ))
        .is_err()
    );
    for backend in ["tc", "tun"] {
        let value = serde_json::json!({"backend": backend, "workers": 1});
        let config: honk_config::datapath::DatapathConfig = serde_json::from_value(value).unwrap();
        assert!(config.validate().is_err());
    }
    assert!(
        serde_json::from_str::<honk_config::datapath::DatapathConfig>(
            r#"{"backend":"xdp","workers":null}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<honk_config::datapath::DatapathConfig>(
            r#"{"backend":"xdp","workers":1,"workers":2}"#
        )
        .is_err()
    );
}

#[test]
fn three_and_four_workers_round_trip_and_require_restart() {
    use honk_config::datapath::DatapathConfig;
    let dae = |w: u8| {
        let src = format!(
            "datapath {{ backend: xdp\n direct: endpoint\n workers: {w}\n interface {{ lan0: lan }} }}"
        );
        honk_config::parser::parse_dae_config(&src)
            .unwrap_or_else(|e| panic!("physical workers: {w} must parse: {e}"))
            .datapath
            .unwrap()
    };
    let active = dae(2);
    for w in [3, 4] {
        let candidate = dae(w);
        let json = serde_json::to_string(&candidate).unwrap();
        let yaml = serde_yaml::to_string(&candidate).unwrap();
        let toml = toml::to_string(&candidate).unwrap();
        for parsed in [
            serde_json::from_str::<DatapathConfig>(&json).unwrap(),
            serde_yaml::from_str(&yaml).unwrap(),
            toml::from_str(&toml).unwrap(),
        ] {
            parsed.validate().unwrap();
            assert_eq!(parsed.effective_workers(), w);
            assert!(candidate.same_device_setup(&parsed));
            assert!(!active.same_device_setup(&parsed));
        }
    }
    let mut value = serde_json::to_value(&active).unwrap();
    for w in [0, 5, 8] {
        value["workers"] = w.into();
        assert!(
            serde_json::from_value::<DatapathConfig>(value.clone())
                .unwrap()
                .validate()
                .is_err()
        );
    }
    value["workers"] = 256.into();
    assert!(serde_json::from_value::<DatapathConfig>(value).is_err());
}

#[test]
fn removed_router_settings_reject_dae_includes_json_and_toml() {
    use honk_config::datapath::DatapathConfig;
    let directory = tempfile::tempdir().unwrap();
    let main = directory.path().join("main.dae");
    let part = directory.path().join("profile.dae");
    std::fs::write(
        &main,
        "include { profile.dae }\ndatapath { backend: xdp\ninterface { lan0: lan } }",
    )
    .unwrap();
    for (dae, json, toml) in [
        (
            "direct: core",
            serde_json::json!({"direct":"core"}),
            "direct='core'",
        ),
        (
            "direct: endpoint\nfirewall {}",
            serde_json::json!({"direct":"endpoint","firewall":{}}),
            "direct='endpoint'\n[firewall]",
        ),
        (
            "direct: endpoint\nnat {}",
            serde_json::json!({"direct":"endpoint","nat":{}}),
            "direct='endpoint'\n[nat]",
        ),
    ] {
        std::fs::write(&part, format!("datapath {{ {dae} }}")).unwrap();
        assert!(Config::from_file(main.to_str().unwrap()).is_err(), "{dae}");
        let mut valid =
            serde_json::json!({"backend":"xdp","interfaces":[{"name":"lan0","role":"lan"}]});
        valid
            .as_object_mut()
            .unwrap()
            .extend(json.as_object().unwrap().clone());
        assert!(
            serde_json::from_value::<DatapathConfig>(valid).is_err(),
            "{json}"
        );
        let input = format!("backend='xdp'\ninterfaces=[{{ name='lan0', role='lan' }}]\n{toml}");
        assert!(toml::from_str::<DatapathConfig>(&input).is_err(), "{input}");
    }
    for removed in ["nat", "firewall"] {
        let mut v = serde_json::json!({"backend":"xdp","direct":"endpoint","interfaces":[{"name":"lan0","role":"lan"}]});
        v[removed] = serde_json::Value::Null;
        assert!(serde_json::from_value::<DatapathConfig>(v).is_err());
    }
}

#[test]
fn native_direct_profile_is_rejected_by_both_adapters() {
    let source = |direct: &str| {
        format!("datapath {{\n backend: xdp\n direct: {direct}\n interface {{\n eth0: lan\n }}\n}}")
    };
    honk_config::parser::parse_dae_config(&source("endpoint")).unwrap();
    assert!(honk_config::parser::parse_dae_config(&source("native")).is_err());
    assert!(serde_json::from_value::<honk_config::datapath::DatapathConfig>(
        serde_json::json!({"backend": "xdp", "direct": "native", "interfaces": [{"name": "eth0", "role": "lan"}]})
    )
    .is_err());
}

#[test]
fn xdp_requires_explicit_supported_execution_and_interfaces() {
    for body in [
        "backend: xdp\n interface {\n eth0: lan\n }",
        "backend: xdp\n direct: endpoint\n interface {\n eth0: lan\n eth0: wan\n }",
        "backend: tc\n direct: endpoint",
        "backend: xdp\n direct: endpoint\n interface {\n eth0: lan\n }\n firewall {\n original {\n default: allow\n }\n }",
        "backend: xdp\n direct: endpoint\n interface {\n auto: lan\n }",
        "backend: xdp\n direct: endpoint\n queue: 0\n interface {\n eth0: lan\n }",
    ] {
        assert!(
            honk_config::parser::parse_dae_config(&format!("datapath {{\n {body}\n }}")).is_err(),
            "accepted {body}"
        );
    }
}

#[test]
fn interface_entries_reject_nested_settings_and_empty_blocks() {
    for entry in [
        "lan0: lan {\n xsk_mode: zerocopy\n }",
        "lan0: lan {}",
        "lan0: lan {\n }",
    ] {
        let source = format!(
            "datapath {{\n backend: xdp\n direct: endpoint\n interface {{\n {entry}\n }}\n }}"
        );
        let error = honk_config::parser::parse_dae_config_with_detailed_diagnostics(
            &source,
            &mut Vec::new(),
        )
        .unwrap_err();
        assert_eq!(error.diagnostic.code, "nested-interface-block", "{source}");
        assert_eq!(error.category, honk_config::error::ErrorCategory::Parse);
    }
}

#[test]
fn xdp_binding_adapters_preserve_copy_opt_in_and_effective_restart_identity() {
    let source = |setting: &str| {
        format!(
            "datapath {{\n backend: xdp\n direct: endpoint\n {setting}\n interface {{ dut0: lan }}\n}}"
        )
    };
    let omitted = honk_config::parser::parse_dae_config(&source(""))
        .unwrap()
        .datapath
        .unwrap();
    for (mode, expected) in [
        (None, XskMode::ZeroCopy),
        (Some("auto"), XskMode::Auto),
        (Some("copy"), XskMode::Copy),
        (Some("zerocopy"), XskMode::ZeroCopy),
    ] {
        let setting = mode
            .map(|mode| format!("xsk_mode: {mode}"))
            .unwrap_or_default();
        let dae = honk_config::parser::parse_dae_config(&source(&setting))
            .unwrap()
            .datapath
            .unwrap();
        let mut value = serde_json::json!({
            "datapath": {
                "backend": "xdp",
                "direct": "endpoint",
                "interfaces": [{"name": "dut0", "role": "lan"}]
            }
        });
        if let Some(mode) = mode {
            value["datapath"]["xsk_mode"] = mode.into();
        }
        let json = Config::from_json_str(&value.to_string()).unwrap();
        json.validate().unwrap();
        let json = json.datapath.unwrap();
        assert_eq!(dae, json);
        assert_eq!(dae.xsk_mode, mode.map(|_| expected));
        assert_eq!(dae.effective_xsk_mode(), expected);
        assert_eq!(
            omitted.same_device_setup(&dae),
            expected == XskMode::ZeroCopy
        );
        assert_eq!(
            dae.same_device_setup(&omitted),
            expected == XskMode::ZeroCopy
        );
        let decoded: honk_config::datapath::DatapathConfig =
            serde_json::from_str(&serde_json::to_string(&dae).unwrap()).unwrap();
        assert_eq!(decoded, dae);
        if mode.is_none() {
            value["datapath"]["xsk_mode"] = serde_json::Value::Null;
            let null = Config::from_json_str(&value.to_string()).unwrap();
            null.validate().unwrap();
            assert_eq!(null.datapath.unwrap(), omitted);
        }
    }
    assert!(
        honk_config::parser::parse_dae_config(&source("xsk_mode: copy\n xsk_mode: zerocopy"))
            .is_err()
    );
    for mode in ["auto", "copy", "zerocopy"] {
        assert!(
            honk_config::parser::parse_dae_config(&format!(
                "datapath {{\n backend: tc\n xsk_mode: {mode}\n}}"
            ))
            .is_err()
        );
        assert!(
            Config::from_json_str(&format!(
                r#"{{"datapath":{{"backend":"tc","xsk_mode":"{mode}"}}}}"#
            ))
            .unwrap()
            .validate()
            .is_err()
        );
    }
}

#[test]
fn included_xsk_mode_preserves_explicit_copy_and_rejects_duplicate_claims() {
    let directory = tempfile::tempdir().unwrap();
    let entry = directory.path().join("main.dae");
    let child = directory.path().join("child.dae");
    let source = "include { child.dae }\ndatapath {\n backend: xdp\n direct: endpoint\n interface { dut0: lan }\n}";
    std::fs::write(&entry, source).unwrap();
    for (setting, expected) in [
        ("xsk_mode: auto", XskMode::Auto),
        ("", XskMode::ZeroCopy),
        ("xsk_mode: copy", XskMode::Copy),
        ("xsk_mode: zerocopy", XskMode::ZeroCopy),
    ] {
        std::fs::write(&child, format!("datapath {{ {setting} }}")).unwrap();
        let config = Config::from_file(entry.to_str().unwrap()).unwrap();
        let datapath = config.datapath.unwrap();
        assert_eq!(datapath.effective_xsk_mode(), expected);
        assert_eq!(datapath.xsk_mode, (!setting.is_empty()).then_some(expected));
    }
    std::fs::write(&entry, format!("{source}\ndatapath {{ xsk_mode: copy }}")).unwrap();
    assert!(Config::from_file(entry.to_str().unwrap()).is_err());
}

fn polling_parameters() -> serde_json::Value {
    // Test values are not calibrated deployment defaults.
    serde_json::json!({
        "pps_enter": 100, "pps_exit": 50, "observation_window_us": 1000,
        "enter_windows": 2, "exit_windows": 1, "max_busy_us": 10,
        "empty_rounds": 1, "budget_window_us": 1000, "budget_us": 100
    })
}

fn calibration_record() -> serde_json::Value {
    serde_json::json!({
        "schema": 1, "counting_revision": 1, "status": "candidate",
        "executable_sha256": "a".repeat(64), "context_sha256": "b".repeat(64),
        "parameter_sha256": "c".repeat(64), "evidence_manifest_sha256": "d".repeat(64)
    })
}

fn dae_fields(value: &serde_json::Value) -> String {
    value
        .as_object()
        .unwrap()
        .iter()
        .map(|(key, value)| {
            if value.is_object() {
                format!("{key} {{\n{}\n}}\n", dae_fields(value))
            } else {
                format!(
                    "{key}: {}\n",
                    value
                        .as_str()
                        .map(str::to_owned)
                        .unwrap_or_else(|| value.to_string())
                )
            }
        })
        .collect()
}

fn polling_source(settings: &str) -> String {
    format!(
        "datapath {{\nbackend: xdp\ndirect: endpoint\ninterface {{ dut0: lan }}\n{settings}\n}}"
    )
}

fn admit_polling_json(busy: &serde_json::Value) -> bool {
    let value = serde_json::json!({"datapath": {
        "backend": "xdp", "direct": "endpoint", "interfaces": [{"name": "dut0", "role": "lan"}],
        "busy_poll": busy
    }});
    Config::from_json_str(&value.to_string())
        .and_then(|config| config.validate())
        .is_ok()
}

fn assert_polling_admission(busy: &serde_json::Value, accepted: bool) {
    let dae = polling_source(&format!("busy_poll {{\n{}\n}}", dae_fields(busy)));
    assert_eq!(
        honk_config::parser::parse_dae_config(&dae).is_ok(),
        accepted,
        "{dae}"
    );
    assert_eq!(admit_polling_json(busy), accepted, "{busy}");
}

#[test]
fn polling_modes_preserve_presence_and_reload_identity() {
    use honk_config::datapath::PollMode;
    let omitted = honk_config::parser::parse_dae_config(&polling_source(""))
        .unwrap()
        .datapath
        .unwrap();
    assert_eq!(omitted.poll_mode, None);
    assert_eq!(omitted.effective_poll_mode(), PollMode::Adaptive);
    for (mode, expected) in [("event", PollMode::Event), ("adaptive", PollMode::Adaptive)] {
        let settings = format!(
            "poll_mode: {mode}\nbusy_poll {{\n{}\n}}",
            dae_fields(&polling_parameters())
        );
        let configured = honk_config::parser::parse_dae_config(&polling_source(&settings))
            .unwrap()
            .datapath
            .unwrap();
        assert_eq!(configured.poll_mode, Some(expected));
        assert_eq!(configured.effective_poll_mode(), expected);
        assert_ne!(configured, omitted);
        assert!(configured.same_device_setup(&omitted));
        assert!(omitted.same_device_setup(&configured));
        let decoded: honk_config::datapath::DatapathConfig =
            serde_json::from_str(&serde_json::to_string(&configured).unwrap()).unwrap();
        assert_eq!(decoded, configured);
        assert!(
            honk_config::parser::parse_dae_config(&format!(
                "datapath {{ backend: tc\npoll_mode: {mode}\n}}"
            ))
            .is_err()
        );
        let typed =
            Config::from_json_str(&format!(r#"{{"datapath":{{"poll_mode":"{mode}"}}}}"#)).unwrap();
        assert!(typed.validate().is_err());
    }
    let encoded = serde_json::to_string(&omitted).unwrap();
    assert_eq!(
        serde_json::from_str::<honk_config::datapath::DatapathConfig>(&encoded).unwrap(),
        omitted
    );
    for key in ["poll_mode", "busy_poll"] {
        assert!(Config::from_json_str(&format!(r#"{{"datapath":{{"{key}":null}}}}"#)).is_err());
    }
    let tc = honk_config::datapath::DatapathConfig {
        busy_poll: Some(serde_json::from_value(polling_parameters()).unwrap()),
        ..Default::default()
    };
    assert!(tc.validate().is_err());
    assert!(
        honk_config::parser::parse_dae_config(&format!(
            "datapath {{ busy_poll {{\n{}\n}} }}",
            dae_fields(&polling_parameters())
        ))
        .is_err()
    );
}

#[test]
fn polling_requires_every_integer_and_enforces_all_bounds_in_both_adapters() {
    let valid = polling_parameters();
    assert_polling_admission(&valid, true);
    for key in valid.as_object().unwrap().keys() {
        let mut missing = valid.clone();
        missing.as_object_mut().unwrap().remove(key);
        assert_polling_admission(&missing, false);
        for bad in [
            serde_json::Value::Null,
            serde_json::json!(-1),
            serde_json::json!(1.5),
            serde_json::json!(4294967296_u64),
        ] {
            let mut value = valid.clone();
            value[key] = bad;
            assert_polling_admission(&value, false);
        }
        for token in ["+1", "-0", "1.0", "NaN", "Inf", "1us", "1e2"] {
            let fields = dae_fields(&valid);
            let old = format!("{key}: {}\n", valid[key]);
            let fields = fields.replace(&old, &format!("{key}: {token}\n"));
            assert!(
                honk_config::parser::parse_dae_config(&polling_source(&format!(
                    "busy_poll {{\n{fields}\n}}"
                )))
                .is_err(),
                "{key}={token}"
            );
        }
    }
    for (key, bad) in [
        ("pps_enter", 0),
        ("pps_enter", 50),
        ("pps_exit", 100),
        ("observation_window_us", 0),
        ("observation_window_us", 60_000_001),
        ("enter_windows", 0),
        ("enter_windows", 1),
        ("enter_windows", 65536),
        ("exit_windows", 0),
        ("exit_windows", 65536),
        ("empty_rounds", 0),
        ("empty_rounds", 65536),
        ("max_busy_us", 0),
        ("max_busy_us", 101),
        ("max_busy_us", 1001),
        ("budget_window_us", 0),
        ("budget_window_us", 100),
        ("budget_window_us", 60_000_001),
        ("budget_us", 0),
        ("budget_us", 9),
        ("budget_us", 1000),
    ] {
        let mut value = valid.clone();
        value[key] = bad.into();
        assert_polling_admission(&value, false);
    }
    let mut extremes = valid.clone();
    for (key, value) in [
        ("pps_enter", u32::MAX),
        ("pps_exit", u32::MAX - 1),
        ("observation_window_us", 60_000_000),
        ("enter_windows", 65535),
        ("exit_windows", 65535),
        ("empty_rounds", 65535),
        ("max_busy_us", 1000),
        ("budget_window_us", 60_000_000),
        ("budget_us", 59_999_999),
    ] {
        extremes[key] = value.into();
    }
    assert_polling_admission(&extremes, true);
    let mut minimum = valid;
    for (key, value) in [
        ("pps_enter", 1),
        ("pps_exit", 0),
        ("observation_window_us", 1),
        ("max_busy_us", 1),
        ("budget_window_us", 2),
        ("budget_us", 1),
    ] {
        minimum[key] = value.into();
    }
    assert_polling_admission(&minimum, true);
}

#[test]
fn polling_calibration_is_complete_strict_and_not_a_compatibility_claim() {
    let mut valid = polling_parameters();
    valid["calibration"] = calibration_record();
    assert_polling_admission(&valid, true);
    for status in ["candidate", "qualified"] {
        let mut different_revision = valid.clone();
        different_revision["calibration"]["schema"] = 65535.into();
        different_revision["calibration"]["counting_revision"] = u32::MAX.into();
        different_revision["calibration"]["status"] = status.into();
        assert_polling_admission(&different_revision, true);
    }
    for key in calibration_record().as_object().unwrap().keys() {
        let mut missing = valid.clone();
        missing["calibration"].as_object_mut().unwrap().remove(key);
        assert_polling_admission(&missing, false);
        let mut null = valid.clone();
        null["calibration"][key] = serde_json::Value::Null;
        assert_polling_admission(&null, false);
    }
    for key in [
        "executable_sha256",
        "context_sha256",
        "parameter_sha256",
        "evidence_manifest_sha256",
    ] {
        for bad in [
            "".to_owned(),
            "a".repeat(63),
            "a".repeat(65),
            "A".repeat(64),
            "g".repeat(64),
            "é".repeat(32),
        ] {
            let mut value = valid.clone();
            value["calibration"][key] = bad.into();
            assert_polling_admission(&value, false);
        }
    }
    for (key, bad) in [
        ("schema", serde_json::json!(0)),
        ("schema", serde_json::json!(65536)),
        ("counting_revision", serde_json::json!(0)),
        ("counting_revision", serde_json::json!(4294967296_u64)),
        ("status", serde_json::json!("unknown")),
        ("extra", serde_json::json!(1)),
    ] {
        let mut value = valid.clone();
        value["calibration"][key] = bad;
        assert_polling_admission(&value, false);
    }
    valid["calibration"] = serde_json::Value::Null;
    assert_polling_admission(&valid, false);
}

#[test]
fn polling_unknown_duplicate_and_misplaced_claims_reject() {
    let busy = polling_parameters();
    let fields = dae_fields(&busy);
    let calibration = dae_fields(&calibration_record());
    for extra in [
        "unknown: 1".to_owned(),
        "unknown {}".to_owned(),
        "pps_enter {}".to_owned(),
        "calibration {}".to_owned(),
    ] {
        assert!(
            honk_config::parser::parse_dae_config(&polling_source(&format!(
                "busy_poll {{\n{fields}\n{extra}\n}}"
            )))
            .is_err()
        );
    }
    for key in busy.as_object().unwrap().keys() {
        let duplicate = format!("busy_poll {{\n{fields}\n{key}: {}\n}}", busy[key]);
        assert!(honk_config::parser::parse_dae_config(&polling_source(&duplicate)).is_err());
        let json = serde_json::to_string(&busy).unwrap();
        let duplicate = format!("{},\"{key}\":{}}}", &json[..json.len() - 1], busy[key]);
        assert!(serde_json::from_str::<honk_config::datapath::BusyPollConfig>(&duplicate).is_err());
    }
    for (key, value) in calibration_record().as_object().unwrap() {
        let duplicate = format!(
            "busy_poll {{\n{fields}\ncalibration {{\n{calibration}\n{key}: {}\n}}\n}}",
            value
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| value.to_string())
        );
        assert!(honk_config::parser::parse_dae_config(&polling_source(&duplicate)).is_err());
        let json = calibration_record().to_string();
        let duplicate = format!("{},\"{key}\":{value}}}", &json[..json.len() - 1]);
        assert!(
            serde_json::from_str::<honk_config::datapath::PollCalibration>(&duplicate).is_err()
        );
    }
    for settings in [
        "poll_mode: busy".to_owned(),
        "poll_mode: null".to_owned(),
        "poll_mode {}".to_owned(),
        "poll_mode: event\npoll_mode: adaptive".to_owned(),
        format!("calibration {{\n{calibration}\n}}"),
        format!("busy_poll {{\n{fields}\ncalibration {{\n{calibration}\nunknown {{}}\n}}\n}}"),
        format!(
            "busy_poll {{\n{fields}\ncalibration {{\n{calibration}\n}}\ncalibration {{\n{calibration}\n}}\n}}"
        ),
    ] {
        assert!(honk_config::parser::parse_dae_config(&polling_source(&settings)).is_err());
    }
    for json in [
        r#"{"poll_mode":"event","poll_mode":"adaptive"}"#.to_owned(),
        format!(
            r#"{{"busy_poll":{busy},"busy_poll":{busy}}}"), format!(r#"{{"calibration":{}}}"#,
            calibration_record()
        ),
    ] {
        assert!(serde_json::from_str::<honk_config::datapath::DatapathConfig>(&json).is_err());
    }
    let mut unknown = busy;
    unknown["unknown"] = 1.into();
    assert_polling_admission(&unknown, false);
}

#[test]
fn polling_include_merges_preserve_one_strict_presence_boundary() {
    let directory = tempfile::tempdir().unwrap();
    let entry = directory.path().join("main.dae");
    let child = directory.path().join("child.dae");
    let mut busy = polling_parameters();
    busy["calibration"] = calibration_record();
    let block = format!("busy_poll {{\n{}\n}}", dae_fields(&busy));
    let main = format!(
        "include {{ child.dae }}\n{}",
        polling_source("poll_mode: event")
    );
    std::fs::write(&entry, &main).unwrap();
    std::fs::write(&child, format!("datapath {{\n{block}\n}}")).unwrap();
    let loaded = Config::from_file(entry.to_str().unwrap()).unwrap();
    assert_eq!(
        loaded.datapath.unwrap().busy_poll.unwrap(),
        serde_json::from_value::<honk_config::datapath::BusyPollConfig>(busy).unwrap()
    );
    for duplicate in [
        "poll_mode: event".to_owned(),
        format!("{block}\n}}\ndatapath {{\n{block}"),
    ] {
        std::fs::write(&child, format!("datapath {{\n{duplicate}\n}}")).unwrap();
        assert!(Config::from_file(entry.to_str().unwrap()).is_err());
    }
    std::fs::write(&entry, format!("{main}\ndatapath {{\n{block}\n}}")).unwrap();
    std::fs::write(&child, format!("datapath {{\n{block}\n}}")).unwrap();
    assert!(Config::from_file(entry.to_str().unwrap()).is_err());
}

#[test]
fn programmatic_polling_admission_and_calibration_identity_match_parser_contract() {
    let source = polling_source(&format!(
        "busy_poll {{\n{}\n}}",
        dae_fields(&polling_parameters())
    ));
    let mut config = honk_config::parser::parse_dae_config(&source).unwrap();
    config.validate().unwrap();
    let original = config.datapath.clone().unwrap();
    let datapath = config.datapath.as_mut().unwrap();
    let busy = datapath.busy_poll.as_mut().unwrap();
    busy.calibration = Some(serde_json::from_value(calibration_record()).unwrap());
    assert_ne!(*datapath, original);
    assert!(datapath.same_device_setup(&original));
    let with_calibration = datapath.clone();
    datapath
        .busy_poll
        .as_mut()
        .unwrap()
        .calibration
        .as_mut()
        .unwrap()
        .status = honk_config::datapath::CalibrationStatus::Qualified;
    assert_ne!(*datapath, with_calibration);
    assert!(datapath.same_device_setup(&with_calibration));
    config.validate().unwrap();
    config
        .datapath
        .as_mut()
        .unwrap()
        .busy_poll
        .as_mut()
        .unwrap()
        .enter_windows = 1;
    assert!(config.validate().is_err());
    let busy = config
        .datapath
        .as_mut()
        .unwrap()
        .busy_poll
        .as_mut()
        .unwrap();
    busy.enter_windows = 2;
    busy.calibration.as_mut().unwrap().context_sha256 = "invalid".into();
    assert!(busy.validate().is_err());
    assert!(config.validate().is_err());
}

#[test]
fn calibration_numbers_and_duplicate_optional_child_are_strict() {
    let mut valid = polling_parameters();
    valid["calibration"] = calibration_record();
    for key in ["schema", "counting_revision"] {
        for bad in [
            serde_json::json!(-1),
            serde_json::json!(1.5),
            serde_json::json!("+1"),
            serde_json::json!("NaN"),
            serde_json::json!("Inf"),
        ] {
            let mut value = valid.clone();
            value["calibration"][key] = bad;
            assert_polling_admission(&value, false);
        }
    }
    let json = polling_parameters().to_string();
    let record = calibration_record();
    let duplicate = format!(
        "{},\"calibration\":{record},\"calibration\":{record}}}",
        &json[..json.len() - 1]
    );
    assert!(serde_json::from_str::<honk_config::datapath::BusyPollConfig>(&duplicate).is_err());
}

#[path = "datapath/tun.rs"]
mod tun;

#[path = "datapath/host.rs"]
mod host;

#[path = "datapath/auxiliary.rs"]
mod auxiliary;
