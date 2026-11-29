use super::*;

#[test]
fn clash_ech_opts_imports_valid_configs_and_enforces_strict_validation() {
    let valid_ech = crate::test_support::VALID_ECH_CONFIG_B64;
    let accepted = format!(
        r#"proxies:
  - name: disabled-tls
    type: trojan
    server: disabled-tls.example
    port: 443
    password: secret
    ech-opts:
      enable: false
      config: "not!base64"
      query-server-name: ech.example
      unknown: true
  - name: disabled-ss
    type: ss
    server: disabled-ss.example
    port: 8388
    cipher: aes-128-gcm
    password: secret
    ech-opts:
      enable: false
      config: "not!base64"
  - name: null-ech-opts
    type: trojan
    server: null-ech.example
    port: 443
    password: secret
    ech-opts: null
  - name: omitted-enable
    type: trojan
    server: omitted-enable.example
    port: 443
    password: secret
    ech-opts:
      enabled: true
      config: "not!base64"
  - name: static-ech
    type: trojan
    server: static.example
    port: 443
    password: secret
    ech-opts:
      enable: true
      config: "  {valid_ech}  "
      inactive-extra: false
  - name: static-with-query-name
    type: trojan
    server: static-qsn.example
    port: 443
    password: secret
    ech-opts:
      enable: true
      config: "{valid_ech}"
      query-server-name: cloudflare-ech.com
  - name: discovery-ech
    type: hysteria2
    server: discovery.example
    port: 443
    password: secret
    ech-opts:
      enable: true
  - name: discovery-blank-config
    type: vless
    server: discovery-blank.example
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    tls: true
    ech-opts:
      enable: true
      config: "   "
"#
    );
    let mut diagnostics = Vec::new();
    let nodes = parse_subscription_content_with_diagnostics(
        &Subscription {
            sub_type: SubscriptionType::Clash,
            ..Default::default()
        },
        &accepted,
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
            "disabled-tls",
            "disabled-ss",
            "null-ech-opts",
            "omitted-enable",
            "static-ech",
            "static-with-query-name",
            "discovery-ech",
            "discovery-blank-config",
        ]
    );
    assert!(!nodes[0].tls().unwrap().ech_enabled);
    assert_eq!(nodes[0].tls().unwrap().ech_config, None);
    assert!(!nodes[2].tls().unwrap().ech_enabled);
    assert!(!nodes[3].tls().unwrap().ech_enabled);
    assert!(nodes[4].tls().unwrap().ech_enabled);
    assert_eq!(
        nodes[4].tls().unwrap().ech_config.as_deref(),
        Some(valid_ech)
    );
    assert!(nodes[5].tls().unwrap().ech_enabled);
    assert_eq!(
        nodes[5].tls().unwrap().ech_config.as_deref(),
        Some(valid_ech)
    );
    assert!(nodes[6].tls().unwrap().ech_enabled);
    assert_eq!(nodes[6].tls().unwrap().ech_config, None);
    assert!(nodes[7].tls().unwrap().ech_enabled);
    assert_eq!(nodes[7].tls().unwrap().ech_config, None);

    let rejected = r#"proxies:
  - name: ech-with-tls-false
    type: vless
    server: tls-false.example
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    tls: false
    ech-opts:
      enable: true
  - name: discovery-query-server-name
    type: trojan
    server: qsn.example
    port: 443
    password: secret
    ech-opts:
      enable: true
      query-server-name: cloudflare-ech.com
  - name: unknown-active-subfield
    type: trojan
    server: unknown.example
    port: 443
    password: secret
    ech-opts:
      enable: true
      custom-flag: true
  - name: ss-with-active-ech
    type: ss
    server: ss-ech.example
    port: 8388
    cipher: aes-128-gcm
    password: secret
    ech-opts:
      enable: true
  - name: non-mapping-ech-opts
    type: trojan
    server: non-map.example
    port: 443
    password: secret
    ech-opts: "bad"
  - name: non-bool-enable
    type: trojan
    server: non-bool.example
    port: 443
    password: secret
    ech-opts:
      enable: "true"
  - name: non-string-config
    type: trojan
    server: non-str-cfg.example
    port: 443
    password: secret
    ech-opts:
      enable: true
      config: 123
  - name: non-string-query-name
    type: trojan
    server: non-str-qsn.example
    port: 443
    password: secret
    ech-opts:
      enable: true
      query-server-name: 123
  - name: bad-base64-config
    type: trojan
    server: bad-b64.example
    port: 443
    password: secret
    ech-opts:
      enable: true
      config: "not!base64"
  - name: invalid-wire-config
    type: trojan
    server: bad-wire.example
    port: 443
    password: secret
    ech-opts:
      enable: true
      config: "AA=="
  - name: survivor
    type: socks5
    server: 127.0.0.1
    port: 1080
"#;
    let mut diagnostics = Vec::new();
    let nodes = parse_subscription_content_with_diagnostics(
        &Subscription {
            sub_type: SubscriptionType::Clash,
            ..Default::default()
        },
        rejected,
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
    assert_eq!(
        diagnostics
            .iter()
            .map(|d| (d.entry_index.unwrap(), d.code))
            .collect::<Vec<_>>(),
        [
            (1, "malformed-subscription-entry"),
            (2, "unsupported-subscription-entry"),
            (3, "unsupported-subscription-entry"),
            (4, "unsupported-subscription-entry"),
            (5, "malformed-subscription-entry"),
            (6, "malformed-subscription-entry"),
            (7, "malformed-subscription-entry"),
            (8, "malformed-subscription-entry"),
            (9, "malformed-subscription-entry"),
            (10, "malformed-subscription-entry"),
        ]
    );
}

#[test]
fn clash_reality_with_omitted_tls_accepts_ech_opts_while_explicit_tls_false_rejects() {
    let valid_ech = crate::test_support::VALID_ECH_CONFIG_B64;
    let yaml = format!(
        r#"proxies:
  - name: reality-implicit-tls-discovery
    type: vless
    server: reality-a.example
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    servername: mask.example
    reality-opts:
      public-key: jHkr1EmJCyQxjU0HXJlNblVdXB4Z7yODHJhgJ5lqmzc
    ech-opts:
      enable: true
  - name: reality-implicit-tls-static
    type: vless
    server: reality-b.example
    port: 443
    uuid: 22222222-2222-4222-8222-222222222222
    servername: mask.example
    reality-opts:
      public-key: jHkr1EmJCyQxjU0HXJlNblVdXB4Z7yODHJhgJ5lqmzc
    ech-opts:
      enable: true
      config: "{valid_ech}"
  - name: reality-explicit-tls-false
    type: vless
    server: reality-c.example
    port: 443
    uuid: 33333333-3333-4333-8333-333333333333
    tls: false
    servername: mask.example
    reality-opts:
      public-key: jHkr1EmJCyQxjU0HXJlNblVdXB4Z7yODHJhgJ5lqmzc
    ech-opts:
      enable: true
"#
    );
    let mut diagnostics = Vec::new();
    let nodes = parse_subscription_content_with_diagnostics(
        &Subscription {
            sub_type: SubscriptionType::Clash,
            ..Default::default()
        },
        &yaml,
        &mut diagnostics,
    )
    .unwrap();
    assert_eq!(
        nodes
            .iter()
            .map(|node| node.name.as_str())
            .collect::<Vec<_>>(),
        [
            "reality-implicit-tls-discovery",
            "reality-implicit-tls-static",
        ]
    );
    let first = nodes[0].tls().unwrap();
    assert!(first.enabled);
    assert!(first.reality_public_key.is_some());
    assert!(first.ech_enabled);
    assert_eq!(first.ech_config, None);
    let second = nodes[1].tls().unwrap();
    assert!(second.enabled);
    assert!(second.reality_public_key.is_some());
    assert!(second.ech_enabled);
    assert_eq!(second.ech_config.as_deref(), Some(valid_ech));
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].entry_index, Some(3));
    assert_eq!(diagnostics[0].code, "malformed-subscription-entry");
}
