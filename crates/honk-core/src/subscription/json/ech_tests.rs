use super::sing_box;
use super::tests::json;

#[test]
fn sing_box_tls_ech_imports_valid_pem_and_discovery_modes() {
    let b64 = crate::test_support::VALID_ECH_CONFIG_B64;
    let (first_half, second_half) = b64.split_at(b64.len() / 2);
    let pem_crlf = format!(
        "\r\n-----BEGIN ECH CONFIGS-----\r\n{first_half}\r\n{second_half}\r\n-----END ECH CONFIGS-----\r\n"
    );
    let pem_lines = vec![
        "",
        "-----BEGIN ECH CONFIGS-----\r",
        first_half,
        "",
        second_half,
        "-----END ECH CONFIGS-----\r",
    ];
    let feed = serde_json::json!({"outbounds": [
        {
            "type": "vless",
            "tag": "disabled-ech-tls-on",
            "server": "disabled-on.example",
            "server_port": 443,
            "uuid": "00000000-0000-4000-8000-000000000041",
            "tls": {
                "enabled": true,
                "ech": {
                    "enabled": false,
                    "config_path": "/etc/passwd",
                    "config": "garbage",
                    "unknown": true
                }
            }
        },
        {
            "type": "vless",
            "tag": "disabled-ech-tls-off",
            "server": "disabled-off.example",
            "server_port": 443,
            "uuid": "00000000-0000-4000-8000-000000000042",
            "tls": {
                "enabled": false,
                "ech": {
                    "enabled": false,
                    "config_path": "/etc/passwd",
                    "config": "garbage"
                }
            }
        },
        {
            "type": "trojan",
            "tag": "pem-string-crlf",
            "server": "pem-str.example",
            "server_port": 443,
            "password": "secret",
            "tls": {
                "enabled": true,
                "ech": {
                    "enabled": true,
                    "config": pem_crlf,
                    "pq_signature_schemes_enabled": false
                }
            }
        },
        {
            "type": "trojan",
            "tag": "pem-array-with-qsn",
            "server": "pem-arr.example",
            "server_port": 443,
            "password": "secret",
            "tls": {
                "enabled": true,
                "ech": {
                    "enabled": true,
                    "config": pem_lines,
                    "query_server_name": "cloudflare-ech.com"
                }
            }
        },
        {
            "type": "hysteria2",
            "tag": "discovery-empty-array",
            "server": "disc-arr.example",
            "server_port": 443,
            "password": "secret",
            "tls": {
                "enabled": true,
                "ech": {
                    "enabled": true,
                    "config": []
                }
            }
        },
        {
            "type": "trojan",
            "tag": "discovery-blank-array",
            "server": "disc-blank.example",
            "server_port": 443,
            "password": "secret",
            "tls": {
                "enabled": true,
                "ech": {
                    "enabled": true,
                    "config": ["", "   "]
                }
            }
        },
        {
            "type": "trojan",
            "tag": "discovery-omitted",
            "server": "disc-none.example",
            "server_port": 443,
            "password": "secret",
            "tls": {
                "enabled": true,
                "ech": {
                    "enabled": true
                }
            }
        }
    ]});
    let mut diagnostics = Vec::new();
    let nodes = crate::subscription::parse_subscription_content_with_diagnostics(
        &Default::default(),
        &feed.to_string(),
        &mut diagnostics,
    )
    .unwrap();
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    assert_eq!(
        nodes
            .iter()
            .map(|node| node.name.as_str())
            .collect::<Vec<_>>(),
        [
            "disabled-ech-tls-on",
            "disabled-ech-tls-off",
            "pem-string-crlf",
            "pem-array-with-qsn",
            "discovery-empty-array",
            "discovery-blank-array",
            "discovery-omitted",
        ]
    );
    assert!(!nodes[0].tls().unwrap().ech_enabled);
    assert!(!nodes[1].tls().unwrap().ech_enabled);
    assert!(nodes[2].tls().unwrap().ech_enabled);
    assert_eq!(nodes[2].tls().unwrap().ech_config.as_deref(), Some(b64));
    assert!(nodes[3].tls().unwrap().ech_enabled);
    assert_eq!(nodes[3].tls().unwrap().ech_config.as_deref(), Some(b64));
    assert!(nodes[4].tls().unwrap().ech_enabled);
    assert_eq!(nodes[4].tls().unwrap().ech_config, None);
    assert!(nodes[5].tls().unwrap().ech_enabled);
    assert_eq!(nodes[5].tls().unwrap().ech_config, None);
    assert!(nodes[6].tls().unwrap().ech_enabled);
    assert_eq!(nodes[6].tls().unwrap().ech_config, None);
}

#[test]
fn sing_box_tls_ech_rejects_invalid_pem_paths_and_settings_without_poisoning_siblings() {
    let b64 = crate::test_support::VALID_ECH_CONFIG_B64;
    let valid_pem = format!("-----BEGIN ECH CONFIGS-----\n{b64}\n-----END ECH CONFIGS-----");
    let two_blocks = format!("{valid_pem}\n{valid_pem}");
    let trailing_garbage = format!("{valid_pem}\ntrailing");
    let leading_garbage = format!("leading\n{valid_pem}");
    let ech_keys = format!("-----BEGIN ECH KEYS-----\n{b64}\n-----END ECH KEYS-----");
    let certificate = format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----");
    let pem_header = format!(
        "-----BEGIN ECH CONFIGS-----\nProc-Type: 4,ENCRYPTED\n{b64}\n-----END ECH CONFIGS-----"
    );
    let invalid_wire_pem = "-----BEGIN ECH CONFIGS-----\nAA==\n-----END ECH CONFIGS-----";
    let empty_pem = "-----BEGIN ECH CONFIGS-----\n\n-----END ECH CONFIGS-----";
    let oversized_pem = format!(
        "-----BEGIN ECH CONFIGS-----\n{}\n-----END ECH CONFIGS-----",
        "A".repeat(honk_config::node::MAX_ECH_CONFIG_BASE64_LEN + 1)
    );

    let trojan_with_ech = |tag: &str, ech: serde_json::Value| {
        serde_json::json!({
            "type": "trojan",
            "tag": tag,
            "server": format!("{tag}.example"),
            "server_port": 443,
            "password": "secret",
            "tls": { "enabled": true, "ech": ech },
        })
    };
    let vless_tls_off = |tag: &str, ech: serde_json::Value| {
        serde_json::json!({
            "type": "vless",
            "tag": tag,
            "server": format!("{tag}.example"),
            "server_port": 443,
            "uuid": "00000000-0000-4000-8000-000000000051",
            "tls": { "enabled": false, "ech": ech },
        })
    };

    let rejected = vec![
        vless_tls_off("tls-off-active-ech", serde_json::json!({"enabled": true})),
        vless_tls_off("tls-off-non-map-ech", serde_json::json!("bad")),
        trojan_with_ech(
            "ech-keys",
            serde_json::json!({"enabled": true, "config": ech_keys}),
        ),
        trojan_with_ech(
            "cert-pem",
            serde_json::json!({"enabled": true, "config": certificate}),
        ),
        trojan_with_ech(
            "two-blocks",
            serde_json::json!({"enabled": true, "config": two_blocks}),
        ),
        trojan_with_ech(
            "trailing-garbage",
            serde_json::json!({"enabled": true, "config": trailing_garbage}),
        ),
        trojan_with_ech(
            "leading-garbage",
            serde_json::json!({"enabled": true, "config": leading_garbage}),
        ),
        trojan_with_ech(
            "bare-b64",
            serde_json::json!({"enabled": true, "config": b64}),
        ),
        trojan_with_ech(
            "pem-header",
            serde_json::json!({"enabled": true, "config": pem_header}),
        ),
        trojan_with_ech(
            "empty-pem",
            serde_json::json!({"enabled": true, "config": empty_pem}),
        ),
        trojan_with_ech(
            "invalid-wire-pem",
            serde_json::json!({"enabled": true, "config": invalid_wire_pem}),
        ),
        trojan_with_ech(
            "oversized-pem",
            serde_json::json!({"enabled": true, "config": oversized_pem}),
        ),
        trojan_with_ech(
            "non-string-array",
            serde_json::json!({"enabled": true, "config": [123]}),
        ),
        trojan_with_ech(
            "config-path-only",
            serde_json::json!({"enabled": true, "config_path": "/etc/secret.ech"}),
        ),
        trojan_with_ech(
            "config-path-with-pem",
            serde_json::json!({
                "enabled": true,
                "config": valid_pem,
                "config_path": "/etc/secret.ech",
            }),
        ),
        trojan_with_ech(
            "discovery-qsn",
            serde_json::json!({"enabled": true, "query_server_name": "cloudflare-ech.com"}),
        ),
        trojan_with_ech(
            "unknown-active",
            serde_json::json!({"enabled": true, "pq_signature_schemes_enabled": true}),
        ),
        trojan_with_ech("non-object-ech", serde_json::json!(true)),
    ];

    let mut outbounds = rejected.clone();
    outbounds.push(serde_json::json!({
        "type": "socks",
        "tag": "survivor",
        "server": "127.0.0.1",
        "server_port": 1080,
    }));
    let feed = serde_json::json!({ "outbounds": outbounds });
    let mut diagnostics = Vec::new();
    let nodes = crate::subscription::parse_subscription_content_with_diagnostics(
        &Default::default(),
        &feed.to_string(),
        &mut diagnostics,
    )
    .unwrap();
    assert_eq!(
        nodes
            .iter()
            .map(|node| node.name.as_str())
            .collect::<Vec<_>>(),
        ["survivor"]
    );
    assert_eq!(diagnostics.len(), rejected.len());
    assert!(
        diagnostics
            .iter()
            .all(|d| d.code == "malformed-subscription-entry")
    );
    let rendered = format!("{diagnostics:?}");
    assert!(!rendered.contains("secret.ech"));
    assert!(!rendered.contains("cloudflare-ech.com"));

    assert!(matches!(
        sing_box::normalize(json(&rejected[0].to_string())),
        Err("disabled sing-box TLS has active TLS-only settings")
    ));
    let config_path_with_bad_config = trojan_with_ech(
        "config-path-first",
        serde_json::json!({
            "enabled": true,
            "config": "not-a-pem",
            "config_path": "/etc/secret.ech",
        }),
    );
    assert!(matches!(
        sing_box::normalize(json(&config_path_with_bad_config.to_string())),
        Err("unsupported sing-box ECH config_path")
    ));
}
