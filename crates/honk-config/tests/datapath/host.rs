use super::*;
use honk_config::datapath::DatapathConfig;
use honk_config::parser::parse_dae_config;
use serde_json::json;

fn source(host: &str) -> String {
    xdp_source(&format!("host: {host}"))
}
fn structured(host: serde_json::Value) -> serde_json::Value {
    json!({"xdp":{"host":host}})
}
fn legacy_host(mode: serde_json::Value) -> serde_json::Value {
    json!({"backend":"xdp","direct":"endpoint","host":{"interfaces":["eth0"],"xsk_mode":mode}})
}

fn admitted(value: serde_json::Value) -> bool {
    serde_json::from_value::<DatapathConfig>(value).is_ok_and(|config| config.validate().is_ok())
}

#[test]
fn host_only_and_mixed_adapters_preserve_physical_xsk_settings() {
    for mode in [
        None,
        Some(("copy", XskMode::Copy)),
        Some(("auto", XskMode::Auto)),
    ] {
        let mut dae = source("eth0.100, wg-wan");
        let mut value = structured(json!(["eth0.100", "wg-wan"]));
        if let Some((spelling, _)) = mode {
            dae.push_str(&format!(
                "\ndatapath {{ xdp {{ xsk: {spelling}\n lan: lan0 }} }}"
            ));
            value["xdp"]["xsk"] = json!(spelling);
            value["xdp"]["lan"] = json!(["lan0"]);
        }
        let parsed = honk_config::parser::parse_dae_config(&dae)
            .unwrap()
            .datapath
            .unwrap();
        let decoded: DatapathConfig = serde_json::from_value(value).unwrap();
        decoded.validate().unwrap();
        assert_eq!(parsed, decoded);
        let x = parsed.xdp().unwrap();
        assert_eq!(x.host, ["eth0.100", "wg-wan"]);
        assert_eq!(x.xsk, mode.map(|(_, mode)| mode));
        assert_eq!(
            x.effective_xsk(),
            mode.map_or(XskMode::ZeroCopy, |(_, m)| m)
        );
        assert_eq!(x.lan.len(), usize::from(mode.is_some()));
        let serialized = serde_json::to_value(&parsed).unwrap();
        assert_eq!(serialized["xdp"]["host"], json!(["eth0.100", "wg-wan"]));
        let roundtrip: DatapathConfig = serde_json::from_value(serialized).unwrap();
        assert_eq!(roundtrip, parsed);
    }
    assert!(
        serde_json::to_value(DatapathConfig::Tc(Default::default()))
            .unwrap()
            .get("host")
            .is_none()
    );
    assert!(Config::default().datapath.is_none());
}

#[test]
fn host_requires_unique_bounded_explicit_names_in_both_adapters() {
    for body in [
        "",
        "interface { eth0: lan }",
        "interface { eth0 {} }",
        "interface { eth0 { queue: 0 } }",
        "interface { eth0 }\n queue: 0",
        "interface { eth0 }\n include { child.dae }",
        "interface { eth0 }\n interface { eth1 }",
    ] {
        assert!(
            honk_config::parser::parse_dae_config(&source(body)).is_err(),
            "accepted {body}"
        );
    }
    for host in [
        serde_json::Value::Null,
        json!({}),
        json!({"interfaces": null}),
        json!({"interfaces": ["eth0"], "queue": 0}),
    ] {
        let error = serde_json::from_value::<DatapathConfig>(structured(host.clone()));
        assert!(error.is_err(), "accepted {host}");
    }
    for (names, accepted) in [
        (vec![], false),
        (vec!["eth0", "eth0"], false),
        (vec!["auto"], false),
        (vec!["AUTO"], false),
        (vec!["lo"], false),
        (vec!["eth*"], false),
        (vec![""], false),
        (vec![" foo"], false),
        (vec!["."], false),
        (vec![".."], false),
        (vec!["abcdefghijklmno"], true),
        (vec!["abcdefghijklmnop"], false),
        (vec!["eth0", "eth1", "eth2", "eth3"], true),
        (vec!["eth0", "eth1", "eth2", "eth3", "eth4"], false),
    ] {
        let entries = names
            .iter()
            .map(|name| format!("\"{name}\""))
            .collect::<Vec<_>>()
            .join(",");
        let dae = source(&entries);
        assert_eq!(parse_dae_config(&dae).is_ok(), accepted, "{names:?}");
        assert_eq!(admitted(structured(json!(names))), accepted, "{names:?}");
    }
}

#[test]
fn host_backend_direct_and_presence_boundaries_are_strict() {
    for backend in ["tc", "tun", "xdp"] {
        let value = json!({backend:{"host":["eth0"]}});
        assert_eq!(admitted(value), backend == "xdp");
        assert_eq!(
            parse_dae_config(&format!("datapath {{ {backend} {{ host: eth0 }} }}")).is_ok(),
            backend == "xdp"
        );
        for direct in ["core", "native", "endpoint"] {
            assert!(!admitted(
                json!({backend:{"host":["eth0"],"direct":direct}})
            ));
        }
    }
    for json in [
        r#"{"xdp":{"host":["eth0"],"host":["eth1"]}}"#,
        r#"{"xdp":{"host":null}}"#,
        r#"{"xdp":{"host":["eth0"],"xsk":"copy","xsk":"copy"}}"#,
    ] {
        assert!(serde_json::from_str::<DatapathConfig>(json).is_err());
    }
}

#[test]
fn host_include_and_merged_sections_reject_repeated_blocks() {
    let directory = tempfile::tempdir().unwrap();
    let entry = directory.path().join("main.dae");
    let child = directory.path().join("child.dae");
    let host = "datapath { xdp { host: eth0 } }";
    std::fs::write(&entry, "include { child.dae }\ndatapath { xdp {} }").unwrap();
    std::fs::write(&child, host).unwrap();
    let parsed = Config::from_file(entry.to_str().unwrap()).unwrap();
    assert_eq!(parsed.datapath.unwrap().xdp().unwrap().host, ["eth0"]);
    std::fs::write(
        &entry,
        format!("include {{ child.dae }}\n{}", source("eth0")),
    )
    .unwrap();
    assert!(Config::from_file(entry.to_str().unwrap()).is_err());
    assert!(honk_config::parser::parse_dae_config(&format!("{}\n{host}", source("eth0"))).is_err());
}

#[test]
fn host_exact_identity_is_restart_only_and_independent_of_physical_copy() {
    let initial = honk_config::parser::parse_dae_config(&source("eth0, eth1"))
        .unwrap()
        .datapath
        .unwrap();
    assert!(initial.same_device_setup(&initial.clone()));
    let mut changed = initial.clone();
    changed.xdp_mut().unwrap().host.clear();
    assert!(!initial.same_device_setup(&changed));
    changed = initial.clone();
    changed.xdp_mut().unwrap().host.reverse();
    assert!(!initial.same_device_setup(&changed));
    changed = initial.clone();
    changed.xdp_mut().unwrap().host[0] = "eth2".into();
    assert!(!initial.same_device_setup(&changed));
    changed = initial.clone();
    changed.xdp_mut().unwrap().xsk = Some(XskMode::ZeroCopy);
    assert!(initial.same_device_setup(&changed));
    changed.xdp_mut().unwrap().xsk = Some(XskMode::Copy);
    assert!(!initial.same_device_setup(&changed));
    changed = initial.clone();
    changed.xdp_mut().unwrap().host.push("eth0".into());
    assert!(changed.validate().is_err());
}

#[test]
fn host_only_cannot_claim_multiple_physical_workers() {
    let body = source("eth0");
    assert!(
        honk_config::parser::parse_dae_config(&format!(
            "{body}\n datapath {{ xdp {{ workers: 1 }} }}"
        ))
        .is_ok()
    );
    for w in 2..=4 {
        assert!(
            honk_config::parser::parse_dae_config(&format!(
                "{body}\n datapath {{ xdp {{ workers: {w} }} }}"
            ))
            .is_err()
        );
        assert!(
            honk_config::parser::parse_dae_config(&format!(
                "{body}\n datapath {{ xdp {{ workers: {w}\n lan: lan0 }} }}"
            ))
            .is_ok()
        );
    }
}

fn assert_migration_pointer(error: &str) {
    for path in [
        "doc/migration/en/gateway-host.md",
        "doc/migration/zh/gateway-host.md",
    ] {
        assert!(error.contains(path), "{error}");
    }
}

#[test]
fn removed_host_xsk_mode_reports_migration_in_each_format() {
    let directory = tempfile::tempdir().unwrap();
    for (extension, content) in [
        ("dae", "datapath { backend: xdp\n host { interface { eth0 }\n xsk_mode: copy } }".into()),
        ("dae", "datapath { backend: xdp\n host { interface { eth0 }\n xsk_mode: null } }".into()),
        (
            "json",
            json!({"datapath": legacy_host(json!("copy"))}).to_string(),
        ),
        (
            "json",
            json!({"datapath": legacy_host(json!(null))}).to_string(),
        ),
        (
            "yaml",
            "datapath:\n  backend: xdp\n  direct: endpoint\n  host:\n    interfaces: [eth0]\n    xsk_mode: copy\n".into(),
        ),
        (
            "yml",
            "datapath:\n  backend: xdp\n  direct: endpoint\n  host:\n    interfaces: [eth0]\n    xsk_mode: null\n".into(),
        ),
        (
            "toml",
            "[datapath]\nbackend = 'xdp'\ndirect = 'endpoint'\n[datapath.host]\ninterfaces = ['eth0']\nxsk_mode = 'copy'\n".into(),
        ),
    ] {
        let path = directory.path().join(format!("legacy.{extension}"));
        std::fs::write(&path, &content).unwrap();
        let path = path.to_str().unwrap();
        let error = Config::from_file_with_detailed_diagnostics(path, &mut Vec::new()).unwrap_err();
        assert_eq!(error.diagnostic.code, "removed-host-xsk-mode");
        assert_eq!(error.diagnostic.setting.to_string(), "datapath.host.xsk_mode");
        assert_migration_pointer(&Config::from_file(path).unwrap_err().to_string());
        let error = match extension {
            "dae" => parse_dae_config(&content).unwrap_err().to_string(),
            "json" => {
                assert_migration_pointer(&Config::from_json_str(&content).unwrap_err().to_string());
                serde_json::from_str::<Config>(&content).unwrap_err().to_string()
            }
            "yaml" | "yml" => serde_yaml::from_str::<Config>(&content).unwrap_err().to_string(),
            "toml" => toml::from_str::<Config>(&content).unwrap_err().to_string(),
            _ => unreachable!(),
        };
        assert_migration_pointer(&error);
    }
    let error = serde_json::from_value::<DatapathConfig>(legacy_host(json!(null))).unwrap_err();
    assert_migration_pointer(&error.to_string());
}

#[test]
fn host_bypass_mark_is_checked_by_operator_and_assembled_validation() {
    for (raw, effective) in [
        (None::<u32>, Some(0x100)),
        (Some(0), Some(0x100)),
        (Some(0x200), Some(0x200)),
        (Some(0x37ff_ffff), Some(0x37ff_ffff)),
        (Some(0x0800_0000), None),
        (Some(0x4000_0000), None),
        (Some(0x8000_0000), None),
    ] {
        let mut dae = source("eth0");
        let mut json = json!({"datapath": structured(json!(["eth0"]))});
        if let Some(raw) = raw {
            dae.push_str(&format!("\nglobal {{ so_mark_from_dae: 0x{raw:x} }}"));
            json["global"] = json!({"so_mark_from_dae": raw});
        }
        for config in [
            parse_dae_config(&dae).unwrap(),
            Config::from_json_str(&json.to_string()).unwrap(),
        ] {
            assert_eq!(config.validate().is_ok(), effective.is_some());
            let detailed = config.validate_detailed();
            let assembled = config.validate_assembled();
            if let Some(mark) = effective {
                detailed.unwrap();
                assembled.unwrap();
                assert_eq!(config.required_socket_mark(), Some(mark));
            } else {
                for error in [detailed.unwrap_err(), assembled.unwrap_err()] {
                    assert_eq!(
                        error.diagnostic.setting.to_string(),
                        "global.so_mark_from_dae"
                    );
                    assert!(error.diagnostic.message.contains("effective bypass mark"));
                }
            }
        }
    }
    assert_eq!(Config::default().required_socket_mark(), None);
    let physical = parse_dae_config("datapath { xdp { lan: eth0 } }").unwrap();
    assert_eq!(physical.required_socket_mark(), None);
}

#[test]
fn documented_host_only_configuration_is_admitted() {
    for note in [
        include_str!("../../../../doc/migration/en/gateway-host.md"),
        include_str!("../../../../doc/migration/zh/gateway-host.md"),
    ] {
        let (_, example) = note.split_once("```dae\n").unwrap();
        let (example, _) = example.split_once("```").unwrap();
        let config = parse_dae_config(example).unwrap();
        config.validate().unwrap();
        assert!(!config.global.nfqueue_enable);
        assert_eq!(config.required_socket_mark(), Some(0x100));
        let datapath = config.datapath.unwrap();
        let datapath = datapath.xdp().unwrap();
        assert!(datapath.lan.is_empty() && datapath.wan.is_empty());
        assert!(datapath.effective_dns_projection());
        assert_eq!(datapath.host, ["eth0.100"]);
    }
}
