use honk_config::{
    Config,
    datapath::{DatapathConfig, XskMode},
    parser::parse_dae_config,
};
use serde_json::json;

fn xdp_source(settings: &str) -> String {
    format!("datapath {{ xdp {{\n{settings}\n}} }}")
}
fn xdp(settings: &str) -> DatapathConfig {
    parse_dae_config(&xdp_source(settings))
        .unwrap()
        .datapath
        .unwrap()
}

#[test]
fn explicit_xdp_profile_and_zone_survive_both_adapters() {
    let config = parse_dae_config(&xdp_source("lan: lan0, 'wg0'?\nwan: wan0")).unwrap();
    let encoded = serde_json::to_value(&config).unwrap();
    assert_eq!(
        encoded["datapath"],
        json!({"xdp":{"lan":["lan0","wg0?"],"wan":["wan0"],"host":[]}})
    );
    assert_eq!(
        serde_json::from_value::<Config>(encoded).unwrap().datapath,
        config.datapath
    );
    assert_eq!(Config::default().datapath, None);
    for src in [
        "datapath {}",
        "datapath { tc {} }",
        "datapath { tc {} }\ndatapath {}",
    ] {
        assert!(matches!(
            parse_dae_config(src).unwrap().datapath,
            Some(DatapathConfig::Tc(_))
        ));
    }
}

#[test]
fn bond_interface_with_auto_round_trips_and_requires_restart() {
    let active = xdp("lan: bond0\nxsk: auto");
    let fields = active.xdp().unwrap();
    assert_eq!(fields.effective_xsk(), XskMode::Auto);
    assert_eq!(fields.lan[0].name, "bond0");
    assert_eq!(
        serde_json::from_value::<DatapathConfig>(serde_json::to_value(&active).unwrap()).unwrap(),
        active
    );
    assert!(!active.same_device_setup(&xdp("lan: bond0\nxsk: zerocopy")));
}

#[test]
fn dns_projection_is_strict_and_compares_effective_restart_identity() {
    for (ports, supported) in [
        ("lan: lan0", true),
        ("wan: wan0\nlan: lan0\nhost: host0", true),
        ("wan: wan0", false),
        ("wan: wan0\nlan: wg0?", true),
        ("host: host0", true),
    ] {
        let omitted = xdp(ports);
        assert_eq!(omitted.xdp().unwrap().effective_dns_projection(), supported);
        let serialized = serde_json::to_value(&omitted).unwrap();
        assert!(serialized["xdp"].get("dns_projection").is_none());
        for enabled in [true, false] {
            let mut v = serialized.clone();
            v["xdp"]["dns_projection"] = enabled.into();
            let decoded = serde_json::from_value::<DatapathConfig>(v).unwrap();
            let dae = parse_dae_config(&xdp_source(&format!("{ports}\ndns_projection: {enabled}")));
            assert_eq!(dae.is_ok(), supported);
            assert_eq!(decoded.validate().is_ok(), supported);
            if supported {
                assert_eq!(dae.unwrap().datapath, Some(decoded.clone()));
                assert_eq!(omitted.same_device_setup(&decoded), enabled);
                assert_eq!(decoded.same_device_setup(&omitted), enabled);
                assert_eq!(
                    serde_json::to_value(decoded).unwrap()["xdp"]["dns_projection"],
                    enabled
                );
            }
        }
        let mut v = serialized;
        v["xdp"]["dns_projection"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<DatapathConfig>(v).is_err());
        assert!(parse_dae_config(&xdp_source(&format!("{ports}\ndns_projection: null"))).is_err());
    }
    for k in ["tc", "tun"] {
        assert!(
            serde_json::from_value::<DatapathConfig>(json!({k:{"dns_projection":true}})).is_err()
        );
    }
    assert!(
        serde_json::from_str::<DatapathConfig>(
            r#"{"xdp":{"lan":["lan0"],"dns_projection":true,"dns_projection":false}}"#
        )
        .is_err()
    );
}

#[test]
fn dns_projection_rejections_point_to_the_included_claim() {
    let d = tempfile::tempdir().unwrap();
    let main = d.path().join("main.dae");
    let child = d.path().join("child.dae");
    std::fs::write(&child, xdp_source("dns_projection: false")).unwrap();
    for settings in ["lan: lan0\ndns_projection: true", "wan: wan0"] {
        std::fs::write(
            &main,
            format!("include {{ child.dae }}\n{}", xdp_source(settings)),
        )
        .unwrap();
        let e = honk_config::parser::parse_dae_config_file_with_detailed_diagnostics(
            &main,
            &mut Vec::new(),
        )
        .unwrap_err()
        .diagnostic;
        assert_eq!(e.setting.to_string(), "datapath.xdp.dns_projection");
        assert_eq!(e.line, Some(2));
        assert_eq!(
            e.source.sources().metadata()[e.source.index()]
                .path
                .as_deref(),
            Some(child.canonicalize().unwrap().as_path())
        );
    }
}

#[test]
fn workers_are_strict_xdp_presence_and_restart_identity() {
    let one = xdp("lan: dut0");
    assert_eq!(one.xdp().unwrap().effective_workers(), 1);
    assert!(one.same_device_setup(&xdp("lan: dut0\nworkers: 1")));
    assert!(!one.same_device_setup(&xdp("lan: dut0\nworkers: 2")));
    for v in ["0", "5", "8", "+1", "01", "null", "1\nworkers: 2"] {
        assert!(
            parse_dae_config(&xdp_source(&format!("lan: dut0\nworkers: {v}"))).is_err(),
            "{v}"
        );
    }
    for raw in [
        r#"{"xdp":{"workers":null}}"#,
        r#"{"xdp":{"workers":1,"workers":2}}"#,
        r#"{"tc":{"workers":1}}"#,
        r#"{"tun":{"workers":1}}"#,
    ] {
        assert!(serde_json::from_str::<DatapathConfig>(raw).is_err());
    }
}

#[test]
fn three_and_four_workers_round_trip_and_require_restart() {
    let active = xdp("lan: eth1\nworkers: 2");
    for w in [3, 4] {
        let candidate = xdp(&format!("lan: eth1\nworkers: {w}"));
        for decoded in [
            serde_json::from_str::<DatapathConfig>(&serde_json::to_string(&candidate).unwrap())
                .unwrap(),
            serde_yaml::from_str(&serde_yaml::to_string(&candidate).unwrap()).unwrap(),
            toml::from_str(&toml::to_string(&candidate).unwrap()).unwrap(),
        ] {
            decoded.validate().unwrap();
            assert_eq!(decoded.xdp().unwrap().effective_workers(), w);
            assert!(candidate.same_device_setup(&decoded));
            assert!(!active.same_device_setup(&decoded));
        }
    }
    for w in [0, 5, 8, 256] {
        assert!(
            !serde_json::from_value::<DatapathConfig>(json!({"xdp":{"lan":["eth1"],"workers":w}}))
                .is_ok_and(|v| v.validate().is_ok())
        );
    }
}

#[test]
fn removed_router_settings_reject_dae_includes_json_and_toml() {
    let d = tempfile::tempdir().unwrap();
    let main = d.path().join("main.dae");
    std::fs::write(
        &main,
        "include { child.dae }\ndatapath { xdp { lan: eth1 } }",
    )
    .unwrap();
    for key in [
        "backend",
        "direct",
        "interface",
        "interfaces",
        "host",
        "xsk_mode",
        "workers",
        "poll_mode",
        "dns_projection",
        "busy_poll",
        "firewall",
        "nat",
    ] {
        let claim = if matches!(key, "interface" | "host" | "busy_poll" | "firewall" | "nat") {
            format!("{key} {{}} ")
        } else {
            format!("{key}: private-payload")
        };
        std::fs::write(
            d.path().join("child.dae"),
            format!("datapath {{ {claim} }}"),
        )
        .unwrap();
        let json = json!({"datapath":{key:null}}).to_string();
        for (file, body) in [
            ("legacy.json", json.as_str()),
            (
                "legacy.toml",
                &format!("[datapath]\n{key}='private-payload'"),
            ),
            ("legacy.yaml", &format!("datapath:\n  {key}: null")),
        ] {
            let path = d.path().join(file);
            std::fs::write(&path, body).unwrap();
            let e = Config::from_file_with_detailed_diagnostics(
                path.to_str().unwrap(),
                &mut Vec::new(),
            )
            .unwrap_err();
            assert_eq!(e.diagnostic.code, "removed-datapath-setting", "{key}");
            assert!(!e.to_string().contains("private-payload"));
        }
        let e =
            Config::from_file_with_detailed_diagnostics(main.to_str().unwrap(), &mut Vec::new())
                .unwrap_err();
        assert_eq!(e.diagnostic.code, "removed-datapath-setting");
        assert_eq!(e.diagnostic.setting.to_string(), format!("datapath.{key}"));
    }
}

#[test]
fn removed_settings_consume_yaml_sequence_keys_and_legacy_values() {
    let dir = tempfile::tempdir().unwrap();
    let host_xsk = ("removed-host-xsk-mode", "datapath.host.xsk_mode");
    let direct = ("removed-datapath-setting", "datapath.direct");
    let host = ("removed-datapath-setting", "datapath.host");
    for (file, body, (code, setting)) in [
        (
            "old.yaml",
            "datapath:\n  host:\n    ? [1, 2]\n    : true\n    xsk_mode: copy",
            host_xsk,
        ),
        (
            "old.yaml",
            "datapath:\n  host:\n    xsk_mode: copy\n    ? [1, 2]\n    : true",
            host_xsk,
        ),
        (
            "old.yaml",
            "datapath:\n  direct:\n    ? [1, 2]\n    : true",
            direct,
        ),
        (
            "old.yaml",
            "datapath: {host: {1: true, xsk_mode: copy}}",
            host_xsk,
        ),
        ("old.yaml", "datapath: {direct: {1: 2}}", direct),
        (
            "old.yaml",
            "datapath:\n  host:\n    ? {flag: true}\n    : [1, 2]\n    false: null\n    xsk_mode: copy",
            host_xsk,
        ),
        (
            "old.toml",
            "[datapath]\ndirect = 1979-05-27T07:32:00Z",
            direct,
        ),
        ("old.toml", "[datapath]\nhost = 1979-05-27T07:32:00Z", host),
        (
            "old.json",
            r#"{"datapath":{"host":{"nested":{"xsk_mode":true}}}}"#,
            host,
        ),
        (
            "old.json",
            r#"{"datapath":{"host":null,"direct":"core"}}"#,
            direct,
        ),
        ("old.yaml", "datapath: {host: null, direct: [core]}", host),
        (
            "old.yaml",
            "datapath: {host: {xsk_mode: null}, direct: core}",
            host_xsk,
        ),
    ] {
        let path = dir.path().join(file);
        std::fs::write(&path, body).unwrap();
        let error =
            Config::from_file_with_detailed_diagnostics(path.to_str().unwrap(), &mut Vec::new())
                .unwrap_err()
                .diagnostic;
        assert_eq!(error.code, code, "{body}");
        assert_eq!(error.setting.to_string(), setting, "{body}");
    }
}

#[test]
fn native_direct_profile_is_rejected_by_both_adapters() {
    for v in ["core", "native", "endpoint"] {
        let s = format!("datapath {{ backend: xdp\n direct: {v} }}");
        let e = parse_dae_config(&s).unwrap_err().to_string();
        let structured =
            serde_json::from_value::<Config>(json!({"datapath":{"backend":"xdp","direct":v}}))
                .unwrap_err()
                .to_string();
        if v == "core" {
            for txt in [e, structured] {
                assert!(txt.contains("xdp-core.md"), "{txt}");
            }
        }
    }
}

#[test]
fn xdp_requires_explicit_supported_execution_and_interfaces() {
    for s in [
        "xdp {}",
        "xdp { lan: eth0\nwan: eth0 }",
        "tc { direct: endpoint }",
        "tc { xdp {} }",
        "xdp { lan: auto }",
        "xdp { lan: eth0\nqueue: 0 }",
        "tun {}\nxdp {}",
    ] {
        assert!(
            parse_dae_config(&format!("datapath {{ {s} }}")).is_err(),
            "{s}"
        );
    }
    for raw in [
        "{}",
        r#"{"tc":null}"#,
        r#"{"xdp":null}"#,
        r#"{"tun":null}"#,
        r#"{"tc":{},"xdp":{}}"#,
        r#"{"tc":{},"tc":{}}"#,
        r#"{"unknown":{}}"#,
    ] {
        assert!(
            serde_json::from_str::<DatapathConfig>(raw).is_err(),
            "{raw}"
        );
    }
}

#[test]
fn interface_entries_reject_nested_settings_and_empty_blocks() {
    for s in [
        "lan {}",
        "lan: eth1 {}",
        "lan: eth1 { xsk: copy }",
        "lan:",
        "lan: eth0,",
        "lan: eth0, , eth1",
        "lan: 'wg0?'",
        "lan: 'wg0' ?",
        "lan: wg0 ?",
        "lan: wg0??",
        "lan: ?",
        "lan: 'eth0,eth1'",
        "wan: eth1?",
        "host: eth1?",
    ] {
        assert!(
            parse_dae_config(&xdp_source(&format!("wan: wan0\n{s}"))).is_err(),
            "{s}"
        );
    }
    let mut notes = Vec::new();
    assert!(
        honk_config::parser::parse_dae_config_with_detailed_diagnostics(
            &xdp_source("wan: wan0\nlan: wg0?#note"),
            &mut notes
        )
        .is_err()
    );
    assert!(notes.iter().any(|d| d.code == "legacy-glued-hash"));
}

#[test]
fn xdp_binding_adapters_preserve_copy_opt_in_and_effective_restart_identity() {
    let omitted = xdp("lan: dut0");
    for (v, expected) in [
        (None, XskMode::ZeroCopy),
        (Some("auto"), XskMode::Auto),
        (Some("copy"), XskMode::Copy),
        (Some("zerocopy"), XskMode::ZeroCopy),
    ] {
        let mut raw = json!({"xdp":{"lan":["dut0"]}});
        let mut fields = String::from("lan: dut0");
        if let Some(v) = v {
            fields += &format!("\nxsk: {v}");
            raw["xdp"]["xsk"] = v.into();
        }
        let dae = xdp(&fields);
        assert_eq!(serde_json::from_value::<DatapathConfig>(raw).unwrap(), dae);
        assert_eq!(dae.xdp().unwrap().xsk, v.map(|_| expected));
        assert_eq!(dae.xdp().unwrap().effective_xsk(), expected);
        assert_eq!(
            omitted.same_device_setup(&dae),
            expected == XskMode::ZeroCopy
        );
    }
    assert!(serde_json::from_value::<DatapathConfig>(json!({"xdp":{"xsk":null}})).is_err());
    assert!(parse_dae_config(&xdp_source("lan: dut0\nxsk: copy\nxsk: zerocopy")).is_err());
    for v in ["auto", "copy", "zerocopy"] {
        assert!(parse_dae_config(&format!("datapath {{ tc {{ xsk: {v} }} }}")).is_err());
        assert!(serde_json::from_value::<DatapathConfig>(json!({"tc":{"xsk":v}})).is_err());
    }
}

#[test]
fn included_xsk_mode_preserves_explicit_copy_and_rejects_duplicate_claims() {
    let d = tempfile::tempdir().unwrap();
    let main = d.path().join("main.dae");
    let child = d.path().join("child.dae");
    let load = || Config::from_file(main.to_str().unwrap());
    let write = |first: &str, last: &str| {
        std::fs::write(&main, format!("include {{ child.dae }}\n{first}")).unwrap();
        std::fs::write(&child, last).unwrap();
    };
    for (v, expected) in [
        ("", XskMode::ZeroCopy),
        ("xsk: auto", XskMode::Auto),
        ("xsk: copy", XskMode::Copy),
        ("xsk: zerocopy", XskMode::ZeroCopy),
    ] {
        write(
            &xdp_source("lan: dut0"),
            &xdp_source(&format!("lan: wg0?\n{v}")),
        );
        let parsed = load().unwrap().datapath.unwrap();
        let dp = parsed.xdp().unwrap();
        assert_eq!(dp.effective_xsk(), expected);
        assert_eq!(dp.lan[1].name, "wg0");
        assert!(dp.lan[1].optional);
    }
    for (a, b) in [
        (xdp_source("lan: dut0\nxsk: copy"), xdp_source("xsk: copy")),
        (xdp_source("lan: dut0, wg0"), xdp_source("lan: wg0?")),
        ("datapath {}".into(), xdp_source("lan: dut0")),
        ("datapath {}".into(), "datapath { tun {} }".into()),
        (xdp_source("lan: dut0"), "datapath { tc {} }".into()),
    ] {
        write(&a, &b);
        assert!(load().is_err());
        write(&b, &a);
        assert!(load().is_err());
    }
}

#[test]
fn seed_auto_disables_packet_nfqueue_once() {
    use honk_config::{
        config::ConfigSeed,
        diagnostic::{DiagnosticSources, Severity},
    };
    use serde::de::DeserializeSeed;
    for dp in [
        json!({"xdp":{"lan":["eth0"]}}),
        json!({"tun":{"name":"t0","address4":"192.0.2.1/32","table":202,"rule_priority":10000,"capture":["0.0.0.0/0"]}}),
    ] {
        for body in [
            json!({"datapath":dp}).to_string(),
            format!(r#"{{"datapath":{dp},"global":{{}}}}"#),
            json!([{}, {}, {}, [], [], [], {}, {}, dp]).to_string(),
            json!([[], {}, {}, [], [], [], {}, {}, dp]).to_string(),
            json!({"global":[], "datapath":dp}).to_string(),
        ] {
            let decoded = serde_json::from_str::<Config>(&body).unwrap();
            assert!(!decoded.global.nfqueue_enable);
            let mut notes = Vec::new();
            let decoded = ConfigSeed {
                diagnostics: &mut notes,
                source: DiagnosticSources::new(None).root(),
            }
            .deserialize(&mut serde_json::Deserializer::from_str(&body))
            .unwrap();
            assert!(!decoded.global.nfqueue_enable);
            assert_eq!(notes.len(), 1);
            assert_eq!(
                (notes[0].code, notes[0].severity, notes[0].terminal),
                ("datapath-nfqueue-auto-disabled", Severity::Info, false)
            );
        }
        for legacy in [json!({}), json!({"enabled":false})] {
            let mut notes = Vec::new();
            let body = json!({"datapath":dp,"experimental":{"udp_nfqueue":legacy}}).to_string();
            assert!(
                !Config::from_json_str_with_detailed_diagnostics(&body, &mut notes)
                    .unwrap()
                    .global
                    .nfqueue_enable
            );
            assert_eq!(
                notes
                    .iter()
                    .filter(|d| d.severity == Severity::Info)
                    .count(),
                1
            );
            assert_eq!(
                notes
                    .iter()
                    .filter(|d| d.severity == Severity::Warning)
                    .count(),
                1
            );
        }
        let explicit = json!({"datapath":dp,"global":{"nfqueue_enable":false}});
        let mut notes = Vec::new();
        Config::from_json_str_with_detailed_diagnostics(&explicit.to_string(), &mut notes).unwrap();
        assert!(notes.is_empty());
        for bad in [
            json!({"datapath":dp,"global":{"nfqueue_enable":true}}),
            json!({"datapath":dp,"global":{"nfqueue_enable":false},"experimental":{"udp_nfqueue":{"enabled":true}}}),
        ] {
            assert!(serde_json::from_value::<Config>(bad).is_err());
        }
    }
}

#[test]
fn packet_nfqueue_is_normalized_only_after_includes_merge() {
    let d = tempfile::tempdir().unwrap();
    let entry = d.path().join("main.dae");
    let child = d.path().join("child.dae");
    std::fs::write(
        &entry,
        format!("include {{ child.dae }}\n{}", xdp_source("lan: eth1")),
    )
    .unwrap();
    for (body, enabled, infos, warnings) in [
        ("datapath { xdp { host: eth2 } }", false, 1, 0),
        ("global { nfqueue_enable: false }", false, 0, 0),
        ("experimental { udp_nfqueue {} }", false, 1, 1),
        (
            "experimental { udp_nfqueue { enabled: false } }",
            false,
            1,
            1,
        ),
        ("global { nfqueue_enable: true }", true, 0, 0),
        (
            "global { nfqueue_enable: false }\nexperimental { udp_nfqueue { enabled: true } }",
            true,
            0,
            1,
        ),
    ] {
        std::fs::write(&child, body).unwrap();
        let mut notes = Vec::new();
        let c = Config::from_file_with_detailed_diagnostics(entry.to_str().unwrap(), &mut notes)
            .unwrap();
        assert_eq!(c.global.nfqueue_enable, enabled);
        assert_eq!(c.validate().is_err(), enabled);
        assert_eq!(
            notes
                .iter()
                .filter(|d| d.code == "datapath-nfqueue-auto-disabled")
                .count(),
            infos
        );
        assert_eq!(
            notes
                .iter()
                .filter(|d| d.severity == honk_config::diagnostic::Severity::Warning)
                .count(),
            warnings
        );
    }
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
    xdp_source(&format!("lan: dut0\n{settings}"))
}

fn admit_polling_json(busy: &serde_json::Value) -> bool {
    Config::from_json_str(
        &json!({"datapath":{"xdp":{"lan":["dut0"],"busy_poll":busy}}}).to_string(),
    )
    .and_then(|c| c.validate())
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
    assert_eq!(omitted.xdp().unwrap().poll_mode, None);
    assert_eq!(
        omitted.xdp().unwrap().effective_poll_mode(),
        PollMode::Adaptive
    );
    for (mode, expected) in [("event", PollMode::Event), ("adaptive", PollMode::Adaptive)] {
        let settings = format!(
            "poll_mode: {mode}\nbusy_poll {{\n{}\n}}",
            dae_fields(&polling_parameters())
        );
        let configured = honk_config::parser::parse_dae_config(&polling_source(&settings))
            .unwrap()
            .datapath
            .unwrap();
        assert_eq!(configured.xdp().unwrap().poll_mode, Some(expected));
        assert_eq!(configured.xdp().unwrap().effective_poll_mode(), expected);
        assert_ne!(configured, omitted);
        assert!(configured.same_device_setup(&omitted));
        assert!(omitted.same_device_setup(&configured));
        let decoded: honk_config::datapath::DatapathConfig =
            serde_json::from_str(&serde_json::to_string(&configured).unwrap()).unwrap();
        assert_eq!(decoded, configured);
        assert!(
            honk_config::parser::parse_dae_config(&format!(
                "datapath {{ tc {{\npoll_mode: {mode}\n}} }}"
            ))
            .is_err()
        );
        assert!(
            serde_json::from_value::<DatapathConfig>(json!({"tc":{"poll_mode":mode}})).is_err()
        );
    }
    let encoded = serde_json::to_string(&omitted).unwrap();
    assert_eq!(
        serde_json::from_str::<honk_config::datapath::DatapathConfig>(&encoded).unwrap(),
        omitted
    );
    for key in ["poll_mode", "busy_poll"] {
        assert!(
            Config::from_json_str(&format!(r#"{{"datapath":{{"xdp":{{"{key}":null}}}}}}"#))
                .is_err()
        );
    }
    assert!(
        serde_json::from_value::<DatapathConfig>(json!({"tc":{"busy_poll":polling_parameters()}}))
            .is_err()
    );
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
    for fields in [
        r#""poll_mode":"event","poll_mode":"adaptive""#.into(),
        format!(r#""busy_poll":{busy},"busy_poll":{busy}"#),
        format!(r#""calibration":{}"#, calibration_record()),
    ] {
        assert!(
            serde_json::from_str::<DatapathConfig>(&format!(r#"{{"xdp":{{{fields}}}}}"#)).is_err()
        );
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
    std::fs::write(&child, xdp_source(&block)).unwrap();
    let loaded = Config::from_file(entry.to_str().unwrap()).unwrap();
    assert_eq!(
        loaded
            .datapath
            .unwrap()
            .xdp_mut()
            .unwrap()
            .busy_poll
            .take()
            .unwrap(),
        serde_json::from_value::<honk_config::datapath::BusyPollConfig>(busy).unwrap()
    );
    for duplicate in ["poll_mode: event".to_owned(), format!("{block}\n{block}")] {
        std::fs::write(&child, xdp_source(&duplicate)).unwrap();
        assert!(Config::from_file(entry.to_str().unwrap()).is_err());
    }
    std::fs::write(&entry, format!("{main}\n{}", xdp_source(&block))).unwrap();
    std::fs::write(&child, xdp_source(&block)).unwrap();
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
    let original = config.datapath.as_ref().unwrap().xdp().unwrap().clone();
    let datapath = config.datapath.as_mut().unwrap().xdp_mut().unwrap();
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
        .xdp_mut()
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
        .xdp_mut()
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

#[test]
fn xdp_and_tc_tcp_congestion_control_contract() {
    use honk_config::datapath::TcpCongestionControl::{Bbr, Cubic};
    use honk_config::parser::parse_dae_config;

    let xdp_json = |v: &str| {
        format!(r#"{{"datapath":{{"xdp":{{"lan":["eth0"],"tcp_congestion_control":{v}}}}}}}"#)
    };
    let xdp_yaml =
        |v: &str| format!("datapath:\n  xdp:\n    lan: [eth0]\n    tcp_congestion_control: {v}\n");
    let xdp_toml =
        |v: &str| format!("[datapath.xdp]\nlan = [\"eth0\"]\ntcp_congestion_control = {v}\n");
    let check_json_err = |src: &str| {
        let err =
            Config::from_json_str_with_detailed_diagnostics(src, &mut Vec::new()).unwrap_err();
        assert_eq!(
            err.diagnostic.setting.to_string(),
            "datapath.xdp.tcp_congestion_control"
        );
    };

    let omitted = xdp("lan: eth0");
    assert_eq!(omitted.xdp().unwrap().tcp_congestion_control, None);
    assert_eq!(
        omitted.xdp().unwrap().effective_tcp_congestion_control(),
        Cubic
    );
    assert!(
        serde_json::to_value(&omitted).unwrap()["xdp"]
            .get("tcp_congestion_control")
            .is_none()
    );

    for (raw, exp) in [("cubic", Cubic), ("bbr", Bbr)] {
        let dae = xdp(&format!("lan: eth0\ntcp_congestion_control: {raw}"));
        assert_eq!(dae.xdp().unwrap().tcp_congestion_control, Some(exp));
        assert_eq!(dae.xdp().unwrap().effective_tcp_congestion_control(), exp);

        let quoted = format!("\"{raw}\"");
        let fj = Config::from_json_str(&xdp_json(&quoted)).unwrap();
        let fy: Config = serde_yaml::from_str(&xdp_yaml(raw)).unwrap();
        let ft: Config = toml::from_str(&xdp_toml(&quoted)).unwrap();
        for c in [&fj, &fy, &ft] {
            c.validate().unwrap();
        }
        for dec in [
            fj.datapath.unwrap(),
            fy.datapath.unwrap(),
            ft.datapath.unwrap(),
            serde_json::from_str(&serde_json::to_string(&dae).unwrap()).unwrap(),
            serde_yaml::from_str(&serde_yaml::to_string(&dae).unwrap()).unwrap(),
            toml::from_str(&toml::to_string(&dae).unwrap()).unwrap(),
        ] {
            assert_eq!(dec, dae);
            assert_eq!(omitted.same_device_setup(&dec), exp == Cubic);
            assert_eq!(dec.same_device_setup(&omitted), exp == Cubic);
        }
    }

    let (cubic, bbr) = (
        xdp("lan: eth0\ntcp_congestion_control: cubic"),
        xdp("lan: eth0\ntcp_congestion_control: bbr"),
    );
    assert!(omitted.same_device_setup(&cubic) && cubic.same_device_setup(&omitted));
    assert!(!cubic.same_device_setup(&bbr) && !bbr.same_device_setup(&cubic));

    for bad in ["reno", "bbrv3", "CUBIC", "BBR", ""] {
        let q = format!("\"{bad}\"");
        assert!(
            parse_dae_config(&format!(
                "datapath {{ xdp {{ lan: eth0\ntcp_congestion_control: '{bad}' }} }}"
            ))
            .is_err()
        );
        check_json_err(&xdp_json(&q));
        assert!(serde_yaml::from_str::<Config>(&xdp_yaml(&format!("'{bad}'"))).is_err());
        assert!(toml::from_str::<Config>(&xdp_toml(&q)).is_err());
    }
    assert!(parse_dae_config("datapath { xdp { lan: eth0\ntcp_congestion_control: cubic\ntcp_congestion_control: bbr } }").is_err());
    check_json_err(&xdp_json("null"));
    assert!(serde_yaml::from_str::<Config>(&xdp_yaml("null")).is_err());

    for (val, json_v, toml_v) in [
        ("cubic", "\"cubic\"", Some("\"cubic\"")),
        ("bbr", "\"bbr\"", Some("\"bbr\"")),
        ("null", "null", None),
    ] {
        assert!(
            parse_dae_config(&format!(
                "datapath {{ tc {{ tcp_congestion_control: {val} }} }}"
            ))
            .is_err()
        );
        assert!(
            Config::from_json_str(&format!(
                r#"{{"datapath":{{"tc":{{"tcp_congestion_control":{json_v}}}}}}}"#
            ))
            .is_err()
        );
        assert!(
            serde_yaml::from_str::<Config>(&format!(
                "datapath:\n  tc:\n    tcp_congestion_control: {val}\n"
            ))
            .is_err()
        );
        if let Some(tv) = toml_v {
            assert!(
                toml::from_str::<Config>(&format!(
                    "[datapath.tc]\ntcp_congestion_control = {tv}\n"
                ))
                .is_err()
            );
        }
    }
}

#[path = "datapath/tun.rs"]
mod tun;

#[path = "datapath/host.rs"]
mod host;

#[path = "datapath/auxiliary.rs"]
mod auxiliary;
