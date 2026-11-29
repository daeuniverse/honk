//! Integration tests for share-link ECH query parsing, trimming, precedence, and admission.

use base64::Engine as _;
use honk_config::node::Node;

const UUID_A: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";
const VALID_ECH_B64URL: &str = "ABb-DQASAQAgAAKquwAEAAEAASABYQAA";
const VALID_ECH_STD: &str = "ABb+DQASAQAgAAKquwAEAAEAASABYQAA";
const VALID_ECH_PCT: &str = "ABb%2BDQASAQAgAAKquwAEAAEAASABYQAA";

fn b64(s: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s)
}

fn flat_vless(fields: &[(&str, serde_json::Value)]) -> Result<Node, serde_json::Error> {
    let mut fixture = serde_json::json!({
        "name": "vless-ech",
        "protocol": "vless",
        "address": "example.com:443",
        "host": "example.com",
        "port": 443,
        "password": UUID_A,
    });
    let object = fixture.as_object_mut().expect("object fixture");
    for (field, value) in fields {
        object.insert((*field).to_string(), value.clone());
    }
    serde_json::from_value(fixture)
}

#[test]
fn ech_query_encoding_trimming_precedence_and_non_ech_decoding() {
    let hy2 = Node::from_share_link(&format!(
        "hysteria2://pass@example.com:443/?sni=example.com&ech_config={VALID_ECH_B64URL}"
    ))
    .unwrap();
    assert!(hy2.tls().unwrap().ech_enabled);
    assert_eq!(
        hy2.tls().unwrap().ech_config.as_deref(),
        Some(VALID_ECH_B64URL)
    );

    let tuic_link = format!("tuic://{UUID_A}:p@example.com:443/?ech=1");
    let tuic = Node::from_share_link(&tuic_link).unwrap();
    assert!(tuic.tls().unwrap().ech_enabled);
    assert!(tuic.tls().unwrap().ech_config.is_none());

    for query in [
        format!("ech_config={VALID_ECH_STD}&remark=a+b"),
        format!("ech_config={VALID_ECH_PCT}&remark=a+b"),
        format!("echconfig={VALID_ECH_STD}&remark=a+b"),
        format!("ech={VALID_ECH_STD}&remark=a+b"),
        format!("ech={VALID_ECH_PCT}&remark=a+b"),
        format!("ech_config={VALID_ECH_STD}&ech=1&remark=a+b"),
        format!("ech_config={VALID_ECH_STD}&ech=true&remark=a+b"),
        format!("ech_config={VALID_ECH_STD}&ech=&remark=a+b"),
        format!("ech_config={VALID_ECH_STD}&echconfig=ignored&remark=a+b"),
        format!("ech_config=ignored&ech_config={VALID_ECH_STD}&remark=a+b"),
    ] {
        let node =
            Node::from_share_link(&format!("trojan://pass@example.com:443/?{query}")).unwrap();
        assert!(node.tls().unwrap().ech_enabled, "{query}");
        assert_eq!(
            node.tls().unwrap().ech_config.as_deref(),
            Some(VALID_ECH_STD),
            "{query}"
        );
        assert_eq!(node.name, "a b", "{query}");
    }

    for param in ["ech_config", "echconfig", "ech"] {
        let padded = Node::from_share_link(&format!(
            "trojan://pass@example.com:443/?{param}=%20{VALID_ECH_STD}%20"
        ))
        .unwrap();
        assert!(padded.tls().unwrap().ech_enabled, "{param}");
        assert_eq!(
            padded.tls().unwrap().ech_config.as_deref(),
            Some(VALID_ECH_STD),
            "{param} must store trimmed config"
        );
    }

    assert!(
        Node::from_share_link(
            "trojan://pass@example.com:443/?ech_config=ABb%20DQASAQAgAAKquwAEAAEAASABYQAA"
        )
        .is_err()
    );

    // Non-ECH parameters keep `+` -> space and preserve `=` inside values.
    let ws = Node::from_share_link(
        "trojan://pass@example.com:443/?=ignored&&type=ws&path=%2Fws?k=v+1&sni=a+b&remark=r+1",
    )
    .unwrap();
    assert_eq!(
        ws.transport().unwrap().ws_path.as_deref(),
        Some("/ws?k=v 1")
    );
    assert_eq!(ws.tls().unwrap().sni.as_deref(), Some("a b"));
    assert_eq!(ws.name, "r 1");

    for (query, enabled) in [
        ("ech=1", true),
        ("ech=true", true),
        ("ech=TRUE", true),
        ("ech=0", false),
        ("ech=false", false),
        ("ech=FALSE", false),
        ("ech=", false),
    ] {
        let node =
            Node::from_share_link(&format!("trojan://pass@example.com:443/?{query}")).unwrap();
        assert_eq!(node.tls().unwrap().ech_enabled, enabled, "{query}");
        assert!(node.tls().unwrap().ech_config.is_none(), "{query}");
    }
}

#[test]
fn ech_query_rejections_and_plaintext_boundaries() {
    let conflict_0 = format!("ech_config={VALID_ECH_STD}&ech=0");
    let conflict_false_upper = format!("ech_config={VALID_ECH_STD}&ech=FALSE");
    let conflict_alias = format!("echconfig={VALID_ECH_STD}&ech=false");
    for (query, expected_msg) in [
        ("ech=%FF", "ECH query parameter must be valid UTF-8"),
        ("ech_config=%FF", "ECH query parameter must be valid UTF-8"),
        ("echconfig=%FF", "ECH query parameter must be valid UTF-8"),
        ("ech_config=", "ECH config must not be empty"),
        ("echconfig=", "ECH config must not be empty"),
        ("ech_config=%20", "ECH config must not be empty"),
        (conflict_0.as_str(), "conflicting ECH query parameters"),
        (
            conflict_false_upper.as_str(),
            "conflicting ECH query parameters",
        ),
        (conflict_alias.as_str(), "conflicting ECH query parameters"),
        (
            "ech=https://dns.google/dns-query",
            "unsupported or invalid ECH query parameter",
        ),
        (
            "ech=public.example+https://dns.google/dns-query",
            "unsupported or invalid ECH query parameter",
        ),
    ] {
        let mut diagnostics = Vec::new();
        let error = Node::from_share_link_with_detailed_diagnostics(
            &format!("trojan://PRIVATE_PASS@example.com:443/?{query}"),
            &mut diagnostics,
        )
        .unwrap_err();
        assert_eq!(
            error.diagnostic.setting.to_string(),
            "nodes.ech_config",
            "{query}"
        );
        assert_eq!(error.diagnostic.message, expected_msg, "{query}");
        assert!(!format!("{error:?}").contains("PRIVATE_PASS"));
    }

    // Invalid static ECH payloads fail closed on `nodes.ech_config` through `validate_protocol`.
    for param in ["ech", "ech_config", "echconfig"] {
        for bad in ["AA==", "QUJDMTIz", "not!base64"] {
            let mut diagnostics = Vec::new();
            let error = Node::from_share_link_with_detailed_diagnostics(
                &format!("trojan://PRIVATE_PASS@example.com:443/?{param}={bad}"),
                &mut diagnostics,
            )
            .unwrap_err();
            assert_eq!(
                error.diagnostic.setting.to_string(),
                "nodes.ech_config",
                "{param}={bad}"
            );
            assert!(!format!("{error:?}").contains("PRIVATE_PASS"));
        }
    }

    for query in [
        "security=none&ech=1".to_owned(),
        format!("security=none&ech={VALID_ECH_STD}"),
        format!("security=none&ech_config={VALID_ECH_STD}"),
    ] {
        let mut diagnostics = Vec::new();
        let error = Node::from_share_link_with_detailed_diagnostics(
            &format!("vless://{UUID_A}@example.com:443/?{query}"),
            &mut diagnostics,
        )
        .unwrap_err();
        assert_eq!(
            error.diagnostic.setting.to_string(),
            "nodes.ech_config",
            "{query}"
        );
        assert_eq!(error.diagnostic.message, "ECH requires enabled TLS");
    }
    for query in ["security=none&ech=0", "security=none&ech="] {
        let node =
            Node::from_share_link(&format!("vless://{UUID_A}@example.com:443/?{query}")).unwrap();
        assert!(!node.tls().unwrap().ech_enabled, "{query}");
    }

    let sr_vmess = b64(&format!("auto:{UUID_A}@example.com:443"));
    assert!(Node::from_share_link(&format!("vmess://{sr_vmess}?ech=1")).is_err());
    let sr_tls_link = format!("vmess://{sr_vmess}?tls=1&ech_config={VALID_ECH_STD}");
    let sr_tls = Node::from_share_link(&sr_tls_link).unwrap();
    assert_eq!(
        sr_tls.tls().unwrap().ech_config.as_deref(),
        Some(VALID_ECH_STD)
    );

    for link in [
        "socks5://user:pass@example.com:1080/?ech=1",
        "ss://YWVzLTI1Ni1nY206cGFzcw@example.com:8388/?ech=1",
    ] {
        let node = Node::from_share_link(link).unwrap();
        assert!(node.tls().is_none(), "{link}");
    }

    flat_vless(&[("tls", serde_json::json!(false))]).unwrap();
    assert!(
        flat_vless(&[
            ("tls", serde_json::json!(false)),
            ("ech_enabled", serde_json::json!(true)),
        ])
        .is_err()
    );
}
