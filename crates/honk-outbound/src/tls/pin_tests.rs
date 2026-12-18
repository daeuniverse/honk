use super::*;

#[test]
fn parse_pin_sha256_variants() {
    let hex = "a".repeat(64);
    assert!(parse_pin_sha256(&hex).is_some());
    let colon = (0..32).map(|_| "ab").collect::<Vec<_>>().join(":");
    assert!(parse_pin_sha256(&colon).is_some());
    assert_eq!(parse_pin_sha256(&colon).unwrap(), [0xab; 32]);
    assert!(parse_pin_sha256("zz").is_none());
    assert!(parse_pin_sha256("abcd").is_none());
    // Uppercase hex is valid.
    assert!(parse_pin_sha256(&"AB".repeat(32)).is_some());
}

/// P0: an unparseable pinSHA256 must fail closed — never silently
/// degrade to plain PKI.
#[test]
fn invalid_pin_fails_closed() {
    let mut node = Node {
        name: "pinned".into(),
        host: "example.com".into(),
        address: "example.com:443".into(),
        port: 443,
        outbound: honk_config::node::OutboundConfig::Trojan(Default::default()),
        ..Default::default()
    };
    node.tls_mut().unwrap().pin_sha256 = Some("not-a-pin".into());
    let err = build_connector(&node).unwrap_err();
    assert!(
        err.to_string().contains("invalid tls_pin_sha256"),
        "bad pin must be a hard error: {err}"
    );

    node.tls_mut().unwrap().pin_sha256 = Some(String::new());
    assert!(build_connector(&node).is_err());
}

/// Node admission owns the pin, ALPN and transport; preflight must not
/// re-check them or label a transport failure as an ALPN one.
#[test]
fn preflight_checks_only_the_ech_dependency() {
    let mut node = Node {
        name: "admitted".into(),
        host: "example.com".into(),
        address: "example.com:443".into(),
        port: 443,
        outbound: honk_config::node::OutboundConfig::Trojan(Default::default()),
        ..Default::default()
    };
    node.transport_mut().unwrap().transport = "bogus".into();
    let tls = node.tls_mut().unwrap();
    tls.alpn = vec!["h2".into()];
    tls.pin_sha256 = Some("not-a-pin".into());
    validate_connector_config_with_ech_reader(&node, |_| unreachable!()).unwrap();
}

#[test]
fn hysteria2_empty_pin_placeholder_passes_tls_preflight() {
    let base = "hysteria2://secret@example.com:443";
    for query in [
        "pinSHA256=&insecure=0",
        "pin_sha256=",
        "pinSHA256=&insecure=1",
    ] {
        let node = Node::from_share_link(&format!("{base}?{query}")).unwrap();
        validate_connector_config(&node).unwrap();
    }
    // Node validation rejects a malformed pin before preflight sees it.
    for query in ["pinSHA256=invalid", "pinSHA256=%20"] {
        assert!(Node::from_share_link(&format!("{base}?{query}")).is_err());
    }
}

#[test]
fn non_tls_node_connector_returns_error() {
    let node = Node {
        name: "direct".into(),
        outbound: honk_config::node::OutboundConfig::Direct,
        ..Default::default()
    };
    let error = build_connector(&node).unwrap_err();
    assert!(error.to_string().contains("has no TLS options"), "{error}");
}
