use honk_config::{datapath::DatapathConfig, parser::parse_dae_config};
use serde_json::json;

fn admit(
    backend: &str,
    direct: &str,
    interfaces: &[(&str, &str)],
    host: bool,
    workers: u8,
) -> Option<DatapathConfig> {
    let mut body = String::new();
    let mut fields = json!({});
    if direct != "endpoint" {
        body += &format!("direct: {direct}\n");
        fields["direct"] = direct.into();
    }
    if workers != 1 {
        body += &format!("workers: {workers}\n");
        fields["workers"] = workers.into();
    }
    if host {
        body += "host: host0\n";
        fields["host"] = json!(["host0"]);
    }
    for &(name, role) in interfaces {
        let (key, name) = if role == "l3_lan" {
            ("lan", format!("{name}?"))
        } else {
            (role, name.to_string())
        };
        body += &format!("{key}: {name}\n");
        if fields.get(key).is_none() {
            fields[key] = json!([]);
        }
        fields[key].as_array_mut().unwrap().push(name.into());
    }
    let text = format!("datapath {{ {backend} {{\n{body}}} }}");
    let structured = json!({backend:fields});
    let dae = parse_dae_config(&text)
        .ok()
        .and_then(|config| config.datapath);
    let structured = serde_json::from_value::<DatapathConfig>(structured)
        .ok()
        .filter(|config| config.validate().is_ok());
    assert_eq!(dae, structured, "{text}");
    dae
}

#[test]
fn auxiliary_interface_admission_matches_across_adapters() {
    let physical_and_aux = [("wan0", "wan"), ("wg0", "l3_lan")];
    for (backend, direct, host, workers) in [
        ("tc", "endpoint", false, 1),
        ("tun", "endpoint", false, 1),
        ("xdp", "core", false, 1),
    ] {
        assert!(admit(backend, direct, &physical_and_aux, host, workers).is_none());
    }
    for workers in 1..=4 {
        assert!(admit("xdp", "endpoint", &physical_and_aux, true, workers).is_some());
    }
    for role in ["lan", "wan", "l3_lan"] {
        assert!(
            admit(
                "xdp",
                "endpoint",
                &[("lan0", "lan"), ("host0", role)],
                true,
                1
            )
            .is_none()
        );
    }
    for workers in 1..=4 {
        for host in [true, false] {
            assert!(admit("xdp", "endpoint", &[("wg0", "l3_lan")], host, workers).is_none());
        }
    }
    for (names, workers) in [
        (&[("wg0", "lan"), ("wg0", "l3_lan")][..], 1),
        (
            &[("wan0", "wan"), ("wg0", "l3_lan"), ("wg0", "l3_lan")][..],
            1,
        ),
        (&[("wan0", "wan"), ("auto", "l3_lan")][..], 1),
    ] {
        assert!(admit("xdp", "endpoint", names, false, workers).is_none());
    }
    let config = admit("xdp", "endpoint", &physical_and_aux, false, 2).unwrap();
    assert!(config.xdp().unwrap().lan[0].optional);
    assert!(config.xdp().unwrap().effective_dns_projection());
    let encoded = serde_json::to_string(&config).unwrap();
    let decoded: DatapathConfig = serde_json::from_str(&encoded).unwrap();
    assert_eq!(config, decoded);
    assert!(config.same_device_setup(&decoded));
    let mut changed = decoded;
    changed.xdp_mut().unwrap().lan[0].name = "wg1".into();
    assert!(!config.same_device_setup(&changed));
    changed.xdp_mut().unwrap().lan[0].name = "wg0".into();
    changed.xdp_mut().unwrap().lan[0].optional = false;
    assert!(!config.same_device_setup(&changed));
}

#[test]
fn auxiliary_limit_is_separate_from_physical_limit() {
    let names: Vec<_> = (0..26).map(|index| format!("dut{index}")).collect();
    for (physical, auxiliary, accepted) in [
        (16, 8, true),
        (16, 9, false),
        (17, 1, false),
        (17, 0, false),
        (1, 9, false),
    ] {
        let interfaces: Vec<_> = names[..physical + auxiliary]
            .iter()
            .enumerate()
            .map(|(index, name)| {
                (
                    name.as_str(),
                    if index < physical { "wan" } else { "l3_lan" },
                )
            })
            .collect();
        assert_eq!(
            admit("xdp", "endpoint", &interfaces, false, 1).is_some(),
            accepted
        );
    }
}
