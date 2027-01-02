use super::*;

#[test]
fn uri_rejections_keep_safe_reason_fields_during_admission() {
    let uri = "vless://b831381d-6324-4d53-ad4f-8cda48b30811@private.example:443?pbk=PRIVATE_KEY";
    let invalid = format!(
        "{uri}&packet-encoding=PRIVATE_VALUE#PRIVATE_NAME\n{uri}&mux=xray&concurrency=PRIVATE_VALUE\n{uri}&flow=xtls-rprx-vision&mux=h2mux\n{uri}&vless_mode=PRIVATE_VALUE\n"
    );
    for with_neighbor in [true, false] {
        let body = if with_neighbor {
            format!("{invalid}socks5://127.0.0.1:1080#neighbor\n")
        } else {
            invalid.clone()
        };
        let mut diagnostics = Vec::new();
        let result = parse_subscription_content_with_diagnostics(
            &Subscription::default(),
            &body,
            &mut diagnostics,
        );
        if with_neighbor {
            let nodes = result.unwrap();
            assert_eq!(
                nodes
                    .iter()
                    .map(|node| node.name.as_str())
                    .collect::<Vec<_>>(),
                ["neighbor"]
            );
            assert_eq!(diagnostics.len(), 4);
        } else {
            let error = result.unwrap_err();
            assert_eq!(error.diagnostic.code, "empty-subscription-body");
            assert_eq!(diagnostics.len(), 5);
            assert_eq!(diagnostics.iter().filter(|d| d.terminal).count(), 1);
        }
        for (index, field) in ["packet_encoding", "multiplex.tcp", "flow", "vless_mode"]
            .into_iter()
            .enumerate()
        {
            let diagnostic = &diagnostics[index];
            let ordinal = index + 1;
            assert_eq!(diagnostic.code, "malformed-subscription-entry");
            assert_eq!(
                diagnostic.setting.to_string(),
                format!("entries[{ordinal}].{field}")
            );
            assert_eq!(diagnostic.line, Some(ordinal));
            assert_eq!(diagnostic.entry_index, Some(ordinal));
            assert_eq!(diagnostic.severity, Severity::Warning);
            assert!(!diagnostic.terminal);
            assert_eq!(diagnostic.value, SafeValue::Redacted);
            assert!(diagnostic.source.same_source(&diagnostics[0].source));
            let rendered = format!("{diagnostic:?} {:?}", diagnostic.to_legacy());
            for secret in [
                "PRIVATE_",
                "private.example",
                "b831381d-6324-4d53-ad4f-8cda48b30811",
            ] {
                assert!(!rendered.contains(secret));
            }
        }
    }
}

#[test]
fn terminal_diagnostics_distinguish_encoding_format_and_no_usable_nodes() {
    for (body, code, message) in [
        (
            "/w==",
            "invalid-subscription-encoding",
            "subscription body is not valid UTF-8",
        ),
        (
            "proxies: [PRIVATE_VALUE",
            "invalid-subscription-body",
            "subscription body could not be parsed in a supported format",
        ),
        (
            "proxies: []",
            "empty-subscription-body",
            "subscription body contains no usable nodes",
        ),
    ] {
        let mut diagnostics = Vec::new();
        let error = parse_subscription_content_with_diagnostics(
            &Subscription::default(),
            body,
            &mut diagnostics,
        )
        .unwrap_err();
        assert_eq!(error.diagnostic.code, code);
        assert_eq!(error.diagnostic.message, message);
        assert_eq!(error.diagnostic.value, SafeValue::Redacted);
        assert!(error.diagnostic.terminal);
        assert_eq!(diagnostics, [*error.diagnostic]);
    }
}

fn assert_rejected_ech_url(body: &str, neighbor: &str) {
    let sub = Subscription::default();
    let mut diagnostics = Vec::new();
    let nodes = parse_subscription_content_with_diagnostics(&sub, body, &mut diagnostics).unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].name, neighbor);
    assert_eq!(nodes[0].subscription_id, Some(sub.id));
    assert_eq!(diagnostics.len(), 1);
    let diagnostic = &diagnostics[0];
    assert_eq!(diagnostic.code, "malformed-subscription-entry");
    assert_eq!(diagnostic.setting.to_string(), "entries[1].ech_config");
    assert_eq!(
        diagnostic.message,
        "ECH query parameter does not support resolver URLs"
    );
    assert_eq!(diagnostic.value, SafeValue::Redacted);
    assert!(!diagnostic.terminal);
    assert!(!format!("{diagnostic:?}").contains("secret-"));
}

#[test]
fn ech_resolver_url_rejects_only_its_share_link() {
    assert_rejected_ech_url(
        "trojan://secret-password@secret-host.test:443?ech=https://secret-resolver.test/secret-path#secret-node\n\
         socks5://127.0.0.1:1080#neighbor",
        "neighbor",
    );
}

#[test]
fn structured_stream_rejections_keep_semantic_fields_and_siblings() {
    let overflow = (0..65)
        .map(|index| (format!("x-{index}"), serde_json::json!("PRIVATE_VALUE")))
        .collect::<serde_json::Map<_, _>>();
    let clash = serde_json::json!({
        "name": "PRIVATE_NAME", "type": "vless", "server": "private.example", "port": 443,
        "uuid": "11111111-1111-4111-8111-111111111111", "tls": true, "network": "xhttp"
    });
    let mut too_many = clash.clone();
    too_many["xhttp-opts"] = serde_json::json!({"headers": overflow});
    let mut managed = clash.clone();
    managed["xhttp-opts"] = serde_json::json!({"headers": {"Host": "PRIVATE_VALUE"}});
    let mut ws = clash;
    ws["network"] = serde_json::json!("ws");
    ws["ws-opts"] = serde_json::json!({"headers": {"Connection": "PRIVATE_VALUE"}});
    let sing_box = serde_json::json!({
        "tag": "PRIVATE_NAME", "type": "vless", "server": "private.example", "server_port": 443,
        "uuid": "11111111-1111-4111-8111-111111111111", "transport": {"type": "ws"}
    });
    let mut shared_error = sing_box.clone();
    shared_error["transport"]["headers"] = serde_json::json!({"Connection": ""});
    let mut adapter_error = sing_box.clone();
    adapter_error["transport"]["headers"] = serde_json::json!({"X-Private": false});
    let mut unsupported_adapter = sing_box;
    unsupported_adapter["detour"] = serde_json::json!("PRIVATE_DETOUR");
    for (root, rejected, fields, neighbor) in [
        (
            "proxies",
            vec![too_many, managed, ws],
            [Some("xhttp"), Some("xhttp"), Some("ws_headers")],
            serde_json::json!({"name": "neighbor", "type": "socks5", "server": "127.0.0.1", "port": 1080}),
        ),
        (
            "outbounds",
            vec![shared_error, adapter_error, unsupported_adapter],
            [Some("ws_headers"), None, None],
            serde_json::json!({"tag": "neighbor", "type": "socks", "server": "127.0.0.1", "server_port": 1080}),
        ),
    ] {
        for (with_neighbor, copies) in [(true, 1), (false, 1), (true, 50), (false, 50)] {
            let mut entries = (0..copies)
                .flat_map(|_| rejected.iter().cloned())
                .collect::<Vec<_>>();
            let rejected_count = entries.len();
            let retained_count = rejected_count.min(128);
            let omitted = rejected_count - retained_count;
            let diagnostic_count = retained_count + usize::from(omitted != 0);
            if with_neighbor {
                entries.push(neighbor.clone());
            }
            let body = serde_json::json!({(root): entries}).to_string();
            let mut diagnostics = Vec::new();
            let result = parse_subscription_content_with_diagnostics(
                &Subscription::default(),
                &body,
                &mut diagnostics,
            );
            if with_neighbor {
                let nodes = result.unwrap();
                assert_eq!(
                    nodes
                        .iter()
                        .map(|node| node.name.as_str())
                        .collect::<Vec<_>>(),
                    ["neighbor"]
                );
                assert_eq!(diagnostics.len(), diagnostic_count);
            } else {
                assert_eq!(
                    result.unwrap_err().diagnostic.code,
                    "empty-subscription-body"
                );
                assert_eq!(diagnostics.len(), diagnostic_count + 1);
                assert_eq!(diagnostics.iter().filter(|item| item.terminal).count(), 1);
            }
            if omitted != 0 {
                let summary = &diagnostics[retained_count];
                assert_eq!(summary.code, "subscription-diagnostics-truncated");
                assert_eq!(summary.value, SafeValue::Ordinal(omitted));
                assert!(!summary.terminal);
            }
            for index in 0..retained_count {
                let field = fields[index % fields.len()];
                let diagnostic = &diagnostics[index];
                let ordinal = index + 1;
                let mut setting = format!("{root}[{ordinal}]");
                if let Some(field) = field {
                    setting.push('.');
                    setting.push_str(field);
                }
                assert_eq!(diagnostic.setting.to_string(), setting);
                assert_eq!(diagnostic.code, "malformed-subscription-entry");
                assert_eq!(diagnostic.severity, Severity::Warning);
                assert_eq!(diagnostic.entry_index, Some(ordinal));
                assert_eq!(diagnostic.line, None);
                assert_eq!(diagnostic.value, SafeValue::Ordinal(ordinal));
                assert!(!diagnostic.terminal);
                assert!(diagnostic.source.same_source(&diagnostics[0].source));
                let rendered = format!("{diagnostic:?} {:?}", diagnostic.to_legacy());
                assert!(!rendered.contains("PRIVATE_"));
                assert!(!rendered.contains("private.example"));
            }
        }
    }
}

fn assert_c17_original_indices(
    sub_type: SubscriptionType,
    fixture: &str,
    expected_indices: &[(usize, honk_config::diagnostic::Severity)],
    expected_codes: &[&str],
) {
    let subscription = Subscription {
        sub_type,
        ..Subscription::default()
    };
    let mut diagnostics = Vec::new();
    let nodes =
        parse_subscription_content_with_diagnostics(&subscription, fixture, &mut diagnostics)
            .unwrap();

    assert_eq!(
        nodes
            .iter()
            .map(|node| node.name.as_str())
            .collect::<Vec<_>>(),
        ["usable-proxy"]
    );
    assert_eq!(
        diagnostics
            .iter()
            .map(|diagnostic| (diagnostic.entry_index, diagnostic.severity))
            .collect::<Vec<_>>(),
        expected_indices
            .iter()
            .map(|&(index, severity)| (Some(index), severity))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        diagnostics
            .iter()
            .map(|diagnostic| diagnostic.code)
            .collect::<Vec<_>>(),
        expected_codes
    );
    let rendered = diagnostics
        .iter()
        .map(|diagnostic| format!("{diagnostic:?}"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!rendered.contains("secret.example"));
    assert!(!rendered.contains("secret-password"));
}

#[test]
fn c17_structured_adapters_retain_original_mixed_entry_indices() {
    use honk_config::diagnostic::Severity;

    assert_c17_original_indices(
        SubscriptionType::Simple,
        include_str!("../../../tests/fixtures/c17-mixed-structured.json"),
        &[
            (1, Severity::Info),
            (2, Severity::Warning),
            (3, Severity::Warning),
            (4, Severity::Warning),
        ],
        &[
            "subscription-profile-entry",
            "malformed-subscription-entry",
            "unsupported-subscription-entry",
            "malformed-subscription-entry",
        ],
    );
    assert_c17_original_indices(
        SubscriptionType::Sip008,
        include_str!("../../../tests/fixtures/c17-mixed-sip008.json"),
        &[(1, Severity::Warning), (2, Severity::Warning)],
        &[
            "malformed-subscription-entry",
            "malformed-subscription-entry",
        ],
    );
    assert_c17_original_indices(
        SubscriptionType::Clash,
        include_str!("../../../tests/fixtures/c17-mixed-clash.json"),
        &[
            (1, Severity::Warning),
            (2, Severity::Warning),
            (3, Severity::Warning),
            (4, Severity::Warning),
        ],
        &[
            "unsupported-subscription-entry",
            "malformed-subscription-entry",
            "unsupported-subscription-entry",
            "malformed-subscription-entry",
        ],
    );
}

#[test]
fn c18_physical_lines_and_decoded_parent_survive() {
    use honk_config::diagnostic::Severity;
    for (body, profile, unsupported) in [
        (
            include_str!("../../../tests/fixtures/c18-uri-lines.txt"),
            3,
            4,
        ),
        (
            include_str!("../../../tests/fixtures/c18-record-lines.txt"),
            3,
            6,
        ),
    ] {
        for encoded in [false, true] {
            let content = if encoded {
                base64::engine::general_purpose::STANDARD.encode(body)
            } else {
                body.to_string()
            };
            let mut diagnostics = Vec::new();
            let nodes = parse_subscription_content_with_diagnostics(
                &Subscription::default(),
                &content,
                &mut diagnostics,
            )
            .unwrap();
            assert_eq!(nodes[0].name, "usable");
            assert_eq!(
                diagnostics
                    .iter()
                    .map(|d| (d.line, d.severity))
                    .collect::<Vec<_>>(),
                [
                    (Some(profile), Severity::Info),
                    (Some(unsupported), Severity::Warning)
                ]
            );
            assert_eq!(diagnostics[1].entry_index, Some(unsupported));
            assert_eq!(diagnostics[1].code, "unsupported-subscription-entry");
            let source = &diagnostics[1].source;
            assert_eq!(source.index(), usize::from(encoded));
            assert_eq!(
                source.sources().metadata()[source.index()].parent,
                encoded.then_some(0)
            );
            assert!(diagnostics.iter().all(|d| d.span.is_none()));
        }
    }
}

#[test]
fn c19_body_acceptance_retains_first_usable_and_failure_diagnostics() {
    let sub = Subscription::default();
    let mut diagnostics = Vec::new();
    let nodes =
        parse_subscription_content_with_diagnostics(&sub, C19_PARTIAL, &mut diagnostics).unwrap();
    assert_eq!(
        nodes.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(),
        ["first"]
    );
    assert_eq!(
        diagnostics
            .iter()
            .map(|d| d.entry_index)
            .collect::<Vec<_>>(),
        [Some(1), Some(3)]
    );
    assert_eq!(diagnostics[1].related_indices, [2]);
    let prefix = diagnostics.clone();
    assert!(
        parse_subscription_content_with_diagnostics(&sub, C19_INVALID, &mut diagnostics).is_err()
    );
    assert_eq!(&diagnostics[..prefix.len()], &prefix);
    assert_eq!(
        diagnostics[prefix.len()..]
            .iter()
            .filter(|d| !d.terminal)
            .count(),
        2
    );
    assert_eq!(diagnostics.iter().filter(|d| d.terminal).count(), 1);
}

#[test]
fn profile_diagnostic_budget_preserves_nodes_and_caller_prefix() {
    let sub = Subscription::default();
    let mut diagnostics = Vec::new();
    parse_subscription_content_with_diagnostics(&sub, "STATUS=prefix", &mut diagnostics)
        .unwrap_err();
    let prefix = diagnostics.clone();
    let body = format!(
        "[General]\n{}[Proxy]\nfirst = socks5, 127.0.0.1, 1080\nsecond = socks5, 127.0.0.1, 1080\n",
        "x\n".repeat(4096),
    );
    let nodes = parse_subscription_content_with_diagnostics(&sub, &body, &mut diagnostics).unwrap();
    assert_eq!(
        nodes.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(),
        ["first"]
    );
    assert_eq!(&diagnostics[..prefix.len()], &prefix);
    let retained = &diagnostics[prefix.len()..];
    assert!(
        retained.len() <= 129,
        "retained {} diagnostics",
        retained.len()
    );
    assert_eq!(retained[0].line, Some(2));
    assert_eq!(
        retained.last().unwrap().code,
        "subscription-diagnostics-truncated"
    );
    assert!(!retained.iter().any(|d| d.terminal));
}

#[test]
fn uri_diagnostic_budget_preserves_late_valid_node() {
    let body = format!(
        "{}socks5://127.0.0.1:1080#survivor\n",
        "unknown://host:1234\n".repeat(256)
    );
    let mut diagnostics = Vec::new();
    let nodes = parse_subscription_content_with_diagnostics(
        &Subscription::default(),
        &body,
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
    assert!(diagnostics.len() <= 129);
    assert_eq!(
        diagnostics.last().unwrap().code,
        "subscription-diagnostics-truncated"
    );
}

#[test]
fn truncated_all_invalid_body_keeps_terminal_failure() {
    let body = "unknown://host:1234\n".repeat(256);
    let mut diagnostics = Vec::new();
    assert!(
        parse_subscription_content_with_diagnostics(
            &Subscription::default(),
            &body,
            &mut diagnostics,
        )
        .is_err()
    );
    assert!(diagnostics.len() <= 130);
    assert_eq!(
        diagnostics
            .iter()
            .filter(|diagnostic| !diagnostic.terminal)
            .count(),
        129
    );
    assert!(diagnostics.last().unwrap().terminal);
}

#[test]
fn xhttp_mihomo_options_reach_canonical_nodes_and_identity() {
    let body = r#"proxies:
  - {name: first, type: vless, server: example.com, port: 443, uuid: b831381d-6324-4d53-ad4f-8cda48b30811, tls: true, network: splithttp, alpn: [' h2 ', '', ' '], xhttp-opts: {path: api, host: front.example, mode: stream-up, headers: {X-B: b, x-a: a}, x-padding-bytes: 123-456, no-grpc-header: true, sc-max-each-post-bytes: 4096, sc-min-posts-interval-ms: 0-50}}
  - {name: alias, type: vless, server: example.com, port: 443, uuid: b831381d-6324-4d53-ad4f-8cda48b30811, tls: true, network: xhttp, xhttp-opts: {path: /api/, host: front.example, mode: stream-up, headers: {X-A: a, x-b: b}, x-padding-bytes: {min: 123, max: 456}, no-grpc-header: true, sc-max-each-post-bytes: '4096', sc-min-posts-interval-ms: {min: 0, max: 50}}}
  - {name: changed, type: vless, server: example.com, port: 443, uuid: b831381d-6324-4d53-ad4f-8cda48b30811, tls: true, network: xhttp, xhttp-opts: {path: /changed}}
"#;
    let mut diagnostics = Vec::new();
    let nodes = parse_subscription_content_with_diagnostics(
        &Subscription::default(),
        body,
        &mut diagnostics,
    )
    .unwrap();
    assert_eq!(
        nodes.len(),
        2,
        "equal aliases deduplicate; changed path survives"
    );
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0].code, "duplicate-subscription-entry");
    let options = nodes[0].transport().unwrap().xhttp.as_ref().unwrap();
    assert_eq!(options.path, "/api/");
    assert_eq!(options.host.as_deref(), Some("front.example"));
    assert_eq!(options.mode, honk_config::node::XhttpMode::StreamUp);
    assert_eq!(options.headers.get("x-a").map(String::as_str), Some("a"));
    assert_eq!(
        options.x_padding_bytes,
        honk_config::node::XhttpRange { min: 123, max: 456 }
    );
    assert!(options.no_grpc_header);
    assert_eq!(options.sc_max_each_post_bytes.max, 4096);
    assert_eq!(
        options.sc_min_posts_interval_ms,
        honk_config::node::XhttpRange { min: 0, max: 50 }
    );
    assert_eq!(nodes[0].tls().unwrap().alpn, ["h2"]);
    assert_ne!(nodes[0].id, nodes[1].id);
}

#[test]
fn xhttp_unsupported_raw_presence_salvages_siblings_and_redacts_errors() {
    for field in [
        "download-settings",
        "session-placement",
        "seq-placement",
        "uplink-data-placement",
        "uplink-http-method",
        "x-padding-obfs-mode",
        "PRIVATE_UNKNOWN",
    ] {
        for value in ["null", "''", "{}", "false"] {
            let body = format!(
                "proxies:\n  - {{name: PRIVATE_NAME, type: vless, server: private.example, port: 443, uuid: b831381d-6324-4d53-ad4f-8cda48b30811, network: xhttp, xhttp-opts: {{{field}: {value}}}}}\n  - {{name: survivor, type: socks5, server: 127.0.0.1, port: 1080}}\n"
            );
            let mut diagnostics = Vec::new();
            let nodes = parse_subscription_content_with_diagnostics(
                &Subscription::default(),
                &body,
                &mut diagnostics,
            )
            .unwrap();
            assert_eq!(nodes.len(), 1);
            assert_eq!(nodes[0].name, "survivor");
            assert_eq!(diagnostics.len(), 1);
            assert_eq!(diagnostics[0].entry_index, Some(1));
            let rendered = format!("{diagnostics:?}");
            assert!(!rendered.contains("PRIVATE_"));
            assert!(!rendered.contains("private.example"));
            assert!(!rendered.contains("b831381d-6324-4d53-ad4f-8cda48b30811"));
        }
    }
    for options in [
        "null",
        "{headers: {Connection: close}}",
        "{x-padding-bytes: '0'}",
        "{mode: unsupported}",
    ] {
        let body = format!(
            "proxies: [{{name: invalid, type: vless, server: example.com, port: 443, uuid: b831381d-6324-4d53-ad4f-8cda48b30811, network: xhttp, xhttp-opts: {options}}}]"
        );
        assert!(parse_subscription_content(&Subscription::default(), &body).is_err());
    }
    for alpn in ["[http/1.1]", "[h3]", "[h2, http/1.1]"] {
        let body = format!(
            "proxies: [{{name: invalid, type: vless, server: example.com, port: 443, uuid: b831381d-6324-4d53-ad4f-8cda48b30811, network: xhttp, alpn: {alpn}}}]"
        );
        assert!(parse_subscription_content(&Subscription::default(), &body).is_err());
    }
}

#[test]
fn official_sing_box_and_records_explicitly_reject_xhttp_with_salvage() {
    for transport in ["xhttp", "splithttp"] {
        let body = format!(
            r#"{{"outbounds":[{{"type":"vless","tag":"invalid","server":"example.com","server_port":443,"uuid":"b831381d-6324-4d53-ad4f-8cda48b30811","transport":{{"type":"{transport}"}}}},{{"type":"socks","tag":"survivor","server":"127.0.0.1","server_port":1080}}]}}"#
        );
        let mut diagnostics = Vec::new();
        let nodes = parse_subscription_content_with_diagnostics(
            &Subscription::default(),
            &body,
            &mut diagnostics,
        )
        .unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].name, "survivor");
        assert_eq!(diagnostics.len(), 1);
        for claim in [
            format!("transport={transport}"),
            format!("{transport}=false"),
            format!("{transport}-opts="),
            transport.to_string(),
        ] {
            let body = format!(
                "invalid=trojan,example.com,443,password=secret,{claim}\nsurvivor=socks5,127.0.0.1,1080\n"
            );
            let mut diagnostics = Vec::new();
            let nodes = parse_subscription_content_with_diagnostics(
                &Subscription::default(),
                &body,
                &mut diagnostics,
            )
            .unwrap();
            assert_eq!(nodes.len(), 1, "{claim}");
            assert_eq!(nodes[0].name, "survivor", "{claim}");
            assert_eq!(diagnostics.len(), 1, "{claim}");
        }
    }
}

#[test]
fn vmess_uot_subscription_keeps_distinct_ids_and_salvages_valid_entries() {
    let mut body = String::from("proxies:\n");
    for fields in [
        "name: old",
        "name: bad, udp-over-tcp: {enabled: true, version: 1}",
        "name: uot, udp-over-tcp: true",
        "name: copy, udp_over_tcp: {enabled: true, version: 2}",
        "name: restricted, udp-over-tcp: true, udp: false",
        "name: legacy-uot, udp-over-tcp: true, alterId: 64",
        "name: typo, udp-over-tcp: {enabled: true, verison: 1}",
        "name: vmess-string-version, udp-over-tcp: {enabled: true, version: '2'}",
    ] {
        use std::fmt::Write;
        writeln!(body, "  - {{type: vmess, server: example.com, port: 443, uuid: 11111111-1111-4111-8111-111111111111, {fields}}}").unwrap();
    }
    body.push_str("  - {type: vless, name: vless-string-version, server: example.com, port: 443, uuid: 11111111-1111-4111-8111-111111111111, udp-over-tcp: {enabled: true, version: '2'}}\n");
    let mut diagnostics = Vec::new();
    let nodes = parse_subscription_content_with_diagnostics(
        &Subscription::default(),
        &body,
        &mut diagnostics,
    )
    .unwrap();
    let names: Vec<_> = nodes.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(names, ["old", "uot", "restricted"]);
    assert!(!nodes[2].vmess().unwrap().udp_enabled());
    let codes: Vec<_> = diagnostics
        .iter()
        .map(|d| (d.entry_index.unwrap(), d.code))
        .collect();
    let bad = "unsupported-subscription-entry";
    let malformed = "malformed-subscription-entry";
    assert_eq!(
        codes,
        [
            (2, bad),
            (4, "duplicate-subscription-entry"),
            (6, bad),
            (7, bad),
            (8, malformed),
            (9, malformed)
        ]
    );
}

#[test]
fn vmess_xhttp_tls_and_plain_entries_survive_subscription_dedup() {
    let mut fixture = serde_json::json!({"ps":"posture","add":"example.com","port":443,"id":"b831381d-6324-4d53-ad4f-8cda48b30811","net":"xhttp"});
    let plain = format!(
        "vmess://{}",
        base64::engine::general_purpose::STANDARD.encode(fixture.to_string())
    );
    fixture["tls"] = serde_json::json!("tls");
    let tls = format!(
        "vmess://{}",
        base64::engine::general_purpose::STANDARD.encode(fixture.to_string())
    );
    let mut diagnostics = Vec::new();
    let nodes = parse_subscription_content_with_diagnostics(
        &Subscription::default(),
        &format!("{plain}\n{tls}\n"),
        &mut diagnostics,
    )
    .unwrap();
    assert_eq!(nodes.len(), 2);
    assert!(diagnostics.is_empty());
    assert_ne!(nodes[0].id, nodes[1].id);
    assert_ne!(
        nodes[0].tls().unwrap().enabled,
        nodes[1].tls().unwrap().enabled
    );
}

const XMUX_FILLED: &str = r#"{"maxConcurrency":"1","maxConnections":"0","cMaxReuseTimes":"0","hMaxRequestTimes":"600-900","hMaxReusableSecs":"1800-3000","hKeepAlivePeriod":0}"#;

/// A panel export of one download-split subscription: two upload/download
/// pairs, plus a copy of the first that differs only in name (and, in URI
/// form, a per-node Referer).
fn split_download_exports() -> (String, String) {
    let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
    let pairs = [
        ("first", "up1.example", "down1.example", "r1"),
        ("second", "up2.example", "up2.example", "r2"),
        ("copy", "up1.example", "down1.example", "r3"),
    ];
    let mut uris = String::new();
    let mut clash = String::from("proxies:\n");
    for (name, up, down, referer) in pairs {
        let download = serde_json::json!({"address":down,"port":443,"network":"xhttp",
            "security":"tls","alpn":["h2"],"tlsSettings":{"serverName":format!("sni.{down}"),"fingerprint":"chrome"},
            "xhttpSettings":{"path":"/down","mode":"auto","host":null}});
        let extra = serde_json::json!({"xmux":serde_json::from_str::<serde_json::Value>(XMUX_FILLED).unwrap(),
            "noSSEHeader":false,"scMaxBufferedPosts":60,"scStreamUpServerSecs":"5-10","downloadSettings":download});
        let mut link = url::Url::parse(&format!("vless://{uuid}@{up}:443")).unwrap();
        link.set_fragment(Some(name));
        link.query_pairs_mut()
            .append_pair("encryption", "mlkem768x25519plus.test")
            .append_pair("flow", "xtls-rprx-vision")
            .append_pair("security", "tls")
            .append_pair("sni", &format!("sni.{up}"))
            .append_pair("alpn", "h2")
            .append_pair("fp", "chrome")
            .append_pair("type", "xhttp")
            .append_pair("path", "/up")
            .append_pair("host", "")
            .append_pair("mode", "auto")
            .append_pair("quicSecurity", "none")
            .append_pair("serviceName", "")
            .append_pair(
                "headers",
                &format!(r#"{{"Referer":"https://{referer}.example/"}}"#),
            )
            .append_pair("extra", &extra.to_string());
        uris.push_str(&format!("{link}\n"));
        let download = format!(
            "{{address: {down}, port: 443, network: xhttp, security: tls, alpn: [h2], tlsSettings: {{serverName: sni.{down}, fingerprint: chrome}}, xhttpSettings: {{path: /down, mode: auto}}, x-padding-bytes: 100-1000, no-grpc-header: false, no-sse-header: false, sc-max-buffered-posts: 60, sc-max-each-post-bytes: '1000000', sc-min-posts-interval-ms: '5', sc-stream-up-server-secs: 5-10, reuse-settings: {XMUX_FILLED}, xmux: {XMUX_FILLED}}}"
        );
        clash.push_str(&format!(
            "  - {{name: {name}, type: vless, server: {up}, port: 443, uuid: {uuid}, udp: true, tls: true, servername: sni.{up}, alpn: [h2], client-fingerprint: chrome, flow: xtls-rprx-vision, encryption: mlkem768x25519plus.test, network: xhttp, xhttp-opts: {{path: /up, mode: auto, no-sse-header: false, sc-max-buffered-posts: 60, sc-stream-up-server-secs: 5-10, xmux: {XMUX_FILLED}, reuse-settings: {XMUX_FILLED}, download-settings: {download}}}}}\n"
        ));
    }
    (
        base64::engine::general_purpose::STANDARD.encode(uris),
        clash,
    )
}

#[test]
fn uri_and_clash_exports_of_a_download_split_subscription_import_identically() {
    let (uris, clash) = split_download_exports();
    let mut ids = Vec::new();
    for body in [uris, clash] {
        let mut diagnostics = Vec::new();
        let nodes = parse_subscription_content_with_diagnostics(
            &Subscription::default(),
            &body,
            &mut diagnostics,
        )
        .unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].code, "duplicate-subscription-entry");
        let downloads = nodes
            .iter()
            .map(|node| {
                let view = node
                    .xhttp_download_view()
                    .expect("download peer survives import");
                (
                    view.host().to_owned(),
                    view.tls().unwrap().sni.clone().unwrap(),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            downloads,
            [
                ("down1.example".into(), "sni.down1.example".into()),
                ("up2.example".into(), "sni.up2.example".into())
            ]
        );
        ids.push(
            nodes
                .iter()
                .map(|node| node.id)
                .collect::<std::collections::BTreeSet<_>>(),
        );
    }
    assert_eq!(ids[0], ids[1]);
}

#[test]
fn clash_download_settings_reject_mihomo_inheritance_and_non_mappings() {
    let (_, clash) = split_download_exports();
    let first = clash.lines().nth(1).unwrap();
    for (from, to) in [
        (
            "download-settings: {",
            "download-settings: {server: other.example, ",
        ),
        (
            "download-settings: {",
            "download-settings: {servername: other.example, ",
        ),
        ("download-settings: {", "download-settings: {tls: true, "),
        (
            "download-settings: {",
            "download-settings: {unknown: null, ",
        ),
        ("x-padding-bytes: 100-1000", "x-padding-bytes: 0"),
        ("security: tls, alpn", "security: reality, alpn"),
        ("xmux: {", "xmux: {unknown: 0, "),
        (
            "no-sse-header: false, sc-max-buffered",
            "no-sse-header: maybe, sc-max-buffered",
        ),
        (
            "xhttp-opts: {",
            "xhttp-opts: {download: {address: x, port: 1}, ",
        ),
    ] {
        let body = format!("proxies:\n{}\n", first.replacen(from, to, 1));
        assert!(
            parse_subscription_content(&Subscription::default(), &body).is_err(),
            "{to}"
        );
    }
    for value in ["null", "''", "false", "{server: other.example}"] {
        let body = format!(
            "proxies: [{{name: invalid, type: vless, server: example.com, port: 443, uuid: b831381d-6324-4d53-ad4f-8cda48b30811, tls: true, network: xhttp, xhttp-opts: {{download-settings: {value}}}}}]"
        );
        assert!(
            parse_subscription_content(&Subscription::default(), &body).is_err(),
            "{value}"
        );
    }
}

#[test]
fn ignored_xhttp_options_are_type_checked_alike_in_both_spellings() {
    // The Clash adapter and the share-link `extra` keep separate lists of these.
    for (clash, uri, good, bad) in [
        ("xmux", Some("xmux"), "{}", r#"{"maxConcurrency":"2"}"#),
        ("reuse-settings", None, "{}", r#"{"max-concurrency":"2"}"#),
        ("no-sse-header", Some("noSSEHeader"), "true", r#""yes""#),
        (
            "sc-max-buffered-posts",
            Some("scMaxBufferedPosts"),
            "60",
            "-1",
        ),
        (
            "sc-stream-up-server-secs",
            Some("scStreamUpServerSecs"),
            r#""5-10""#,
            r#""a-b""#,
        ),
    ] {
        let clash_accepts = |value: &str| {
            let body = format!(
                "proxies: [{{name: n, type: vless, server: example.com, port: 443, uuid: b831381d-6324-4d53-ad4f-8cda48b30811, tls: true, network: xhttp, xhttp-opts: {{{clash}: {value}}}}}]"
            );
            parse_subscription_content(&Subscription::default(), &body).is_ok()
        };
        assert!(clash_accepts(good), "{clash}");
        assert!(!clash_accepts(bad), "{clash}");
        let Some(uri) = uri else { continue };
        let uri_accepts = |value: &str| {
            let mut url = url::Url::parse("http://x/").unwrap();
            url.query_pairs_mut()
                .append_pair("type", "xhttp")
                .append_pair("security", "tls")
                .append_pair("extra", &format!(r#"{{"{uri}":{value}}}"#));
            honk_config::node::Node::from_share_link(&format!(
                "vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.com:443?{}#n",
                url.query().unwrap()
            ))
            .is_ok()
        };
        assert!(uri_accepts(good), "{uri}");
        assert!(!uri_accepts(bad), "{uri}");
    }
}

fn wireguard_key(byte: u8) -> String {
    base64::engine::general_purpose::STANDARD.encode([byte; 32])
}

#[test]
fn wireguard_clash_and_both_sing_box_forms_match_uri_identity() {
    use serde_json::json;
    let private = wireguard_key(1);
    let public = wireguard_key(2);
    let psk = wireguard_key(3);
    let canonical = Node::from_share_link(&format!(
        "wireguard://{private}@peer.example:51820?publickey={public}&presharedkey={psk}&address=10.20.30.4/24,fd00::2/64&reserved=1,2,255&allowedips=10.4.5.99/24,2001:db8::42/64&mtu=1400&keepalive=25&udp=0#tunnel"
    )).unwrap();
    let bodies = [
        json!({"proxies":[{"type":"wireguard", "name":"tunnel", "server":"peer.example", "port":"51820", "private-key":private, "public-key":public, "pre-shared-key":psk, "ip":"10.20.30.4/24", "ipv6":"fd00::2/64", "reserved":[1,2,255], "allowed-ips":["2001:db8::42/64","10.4.5.99/24"], "mtu":1400, "persistent-keepalive":25, "udp":false}]}),
        json!({"proxies":[{"type":"wireguard", "name":"tunnel", "private-key":private, "ip":"10.20.30.4/32", "ipv6":"fd00::2/128", "mtu":1400, "udp":false, "peers":[{"server":"peer.example", "port":51820, "public-key":public, "pre-shared-key":psk, "reserved":"AQL/", "allowed-ips":["10.4.5.0/24","2001:db8::/64"], "persistent-keepalive":"25s"}]}]}),
        json!({"outbounds":[{"type":"wireguard", "tag":"tunnel", "server":"peer.example", "server_port":51820, "private_key":private, "peer_public_key":public, "pre_shared_key":psk, "local_address":["10.20.30.4/24","fd00::2/64"], "reserved":[1,2,255], "allowed_ips":["10.4.5.0/24","2001:db8::/64"], "mtu":1400, "persistent_keepalive_interval":25, "network":"tcp", "system_interface":false}]}),
        json!({"endpoints":[{"type":"wireguard", "tag":"tunnel", "private_key":private, "address":["10.20.30.4/24","fd00::2/64"], "mtu":1400, "network":"tcp", "system":false, "peers":[{"address":"peer.example", "port":51820, "public_key":public, "pre_shared_key":psk, "reserved":[1,2,255], "allowed_ips":["10.4.5.0/24","2001:db8::/64"], "persistent_keepalive_interval":25}]}]}),
    ];
    for body in bodies {
        let mut diagnostics = Vec::new();
        let nodes = parse_subscription_content_with_diagnostics(
            &Subscription::default(),
            &body.to_string(),
            &mut diagnostics,
        )
        .unwrap();
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].outbound, canonical.outbound);
        assert_eq!(nodes[0].id, canonical.id);
    }
    let yaml = format!(
        "proxies:\n  - type: wireguard\n    name: yaml\n    server: peer.example\n    port: 51820\n    private-key: {private}\n    public-key: {public}\n    ip: 10.0.0.2/24\n"
    );
    let nodes = parse_subscription_content(
        &Subscription {
            sub_type: SubscriptionType::Clash,
            ..Subscription::default()
        },
        &yaml,
    )
    .unwrap();
    assert_eq!(
        nodes[0].wireguard().unwrap().local_v4.unwrap().to_string(),
        "10.0.0.2"
    );
    assert_eq!(nodes[0].wireguard().unwrap().allowed_ips.len(), 2);
    assert_eq!(nodes[0].wireguard().unwrap().mtu, 1420);
    assert_eq!(nodes[0].network(), None);
}

#[test]
fn wireguard_multiple_peers_reject_only_their_entries_in_mixed_sing_box_profiles() {
    use serde_json::json;
    let peer = json!({"address":"peer.example", "port":51820, "public_key":wireguard_key(2), "allowed_ips":["0.0.0.0/0","::/0"]});
    let endpoint = json!({"type":"wireguard", "tag":"endpoint", "private_key":wireguard_key(1), "address":["10.0.0.2/32"], "peers":[peer]});
    let mut multi = endpoint.clone();
    multi["tag"] = json!("PRIVATE_NAME");
    multi["peers"] = json!([peer, peer]);
    let body = json!({
        "outbounds":[
            {"type":"socks", "tag":"neighbor", "server":"127.0.0.1", "server_port":1080},
            multi,
        ],
        "endpoints":[multi, endpoint]
    });
    let mut diagnostics = Vec::new();
    let nodes = parse_subscription_content_with_diagnostics(
        &Subscription::default(),
        &body.to_string(),
        &mut diagnostics,
    )
    .unwrap();
    assert_eq!(
        nodes
            .iter()
            .map(|node| node.name.as_str())
            .collect::<Vec<_>>(),
        ["neighbor", "endpoint"]
    );
    assert_eq!(diagnostics.len(), 2);
    for (diagnostic, path) in diagnostics.iter().zip(["outbounds[2]", "endpoints[1]"]) {
        assert_eq!(diagnostic.code, "malformed-subscription-entry");
        assert_eq!(diagnostic.setting.to_string(), path);
        assert!(diagnostic.message.contains("exactly one peer"));
        assert!(!diagnostic.terminal);
        let rendered = format!("{diagnostic:?}");
        assert!(!rendered.contains("PRIVATE_NAME"));
        assert!(!rendered.contains(&wireguard_key(1)));
        assert!(!rendered.contains("peer.example"));
    }
}

#[test]
fn wireguard_invalid_foreign_fields_and_conflicting_peer_claims_salvage_neighbors() {
    use serde_json::json;
    let valid = json!({"type":"wireguard", "name":"tunnel", "server":"peer.example", "port":51820, "private-key":wireguard_key(1), "public-key":wireguard_key(2), "ip":"10.0.0.2/24"});
    let mut invalid = Vec::new();
    for (field, value) in [
        ("private-key", json!("PRIVATE_SECRET")),
        ("public-key", json!("AA==")),
        ("ip", json!("10.0.0.2/33")),
        ("ipv6", json!("10.0.0.3/32")),
        ("mtu", json!(575)),
        ("mtu", json!(65536)),
        ("reserved", json!([1, 2, 256])),
        ("reserved", json!("AQI=")),
        ("allowed-ips", json!([])),
        ("persistent-keepalive", json!(-1)),
        ("persistent-keepalive", json!(65536)),
        ("peers", json!([])),
        (
            "peers",
            json!([{"server":"peer.example", "port":51820}, {"server":"peer.example", "port":51821}]),
        ),
        (
            "peers",
            json!([{"server":"different.example", "port":51820, "public-key":wireguard_key(2)}]),
        ),
        (
            "peers",
            json!([{"server":"peer.example", "port":51820, "public-key":wireguard_key(3)}]),
        ),
        ("network", json!("tcp,quic")),
        ("amnezia-wg-option", json!({"jc":4})),
    ] {
        let mut record = valid.clone();
        record[field] = value;
        invalid.push(record);
    }
    let count = invalid.len();
    invalid.push(valid);
    let mut diagnostics = Vec::new();
    let nodes = parse_subscription_content_with_diagnostics(
        &Subscription::default(),
        &json!({"proxies":invalid}).to_string(),
        &mut diagnostics,
    )
    .unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].name, "tunnel");
    assert_eq!(diagnostics.len(), count);
    assert!(
        diagnostics
            .iter()
            .enumerate()
            .all(
                |(index, diagnostic)| diagnostic.entry_index == Some(index + 1)
                    && !diagnostic.terminal
            )
    );
}

#[test]
fn wireguard_uri_subscriptions_preserve_valid_siblings_and_udp_restrictions() {
    let body = format!(
        "wireguard://{}@peer.example:51820?publickey={}&address=10.0.0.2/32&udp=0\nwg://bad.example:51820?pk=PRIVATE_SECRET&peer_pk={}&local_address=10.0.0.3\nsocks5://127.0.0.1:1080#neighbor",
        wireguard_key(1),
        wireguard_key(2),
        wireguard_key(2)
    );
    let mut diagnostics = Vec::new();
    let nodes = parse_subscription_content_with_diagnostics(
        &Subscription::default(),
        &body,
        &mut diagnostics,
    )
    .unwrap();
    assert_eq!(nodes.len(), 2);
    assert_eq!(nodes[0].protocol(), NodeProtocol::WireGuard);
    assert_eq!(nodes[0].network(), Some("tcp"));
    assert_eq!(nodes[1].name, "neighbor");
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(
        diagnostics[0].setting.to_string(),
        "entries[2].wg_private_key"
    );
    assert!(!format!("{:?}", diagnostics[0]).contains("PRIVATE_SECRET"));
}

#[test]
fn wireguard_sing_box_peer_port_aliases_compare_numeric_claims() {
    use serde_json::{Value, json};
    for (port, server_port, accepted) in [
        (json!(51820), json!("51820"), true),
        (json!("51820"), json!(51820), true),
        (Value::Null, json!(51820), true),
        (json!(51820), Value::Null, true),
        (json!(51820), json!(51821), false),
        (json!("bad"), json!(51820), false),
        (Value::Null, Value::Null, false),
    ] {
        let body = json!({"outbounds":[{"type":"socks", "tag":"neighbor", "server":"127.0.0.1", "server_port":1080}],
            "endpoints":[{"type":"wireguard", "tag":"tunnel", "private_key":wireguard_key(1), "address":["10.0.0.2/32"],
                "peers":[{"address":"peer.example", "port":port, "server_port":server_port, "public_key":wireguard_key(2)}]}]});
        let mut diagnostics = Vec::new();
        let nodes = parse_subscription_content_with_diagnostics(
            &Subscription::default(),
            &body.to_string(),
            &mut diagnostics,
        )
        .unwrap();
        assert_eq!(nodes.len(), 1 + usize::from(accepted));
        assert_eq!(diagnostics.len(), usize::from(!accepted));
        if accepted {
            assert_eq!(nodes[1].port, 51820);
        }
    }
}

#[test]
fn quic_pmtud_sing_box_requires_one_boolean() {
    use serde_json::json;
    for proto in ["hysteria2", "tuic", "juicity"] {
        let mut entries = Vec::new();
        for (i, mut options) in [
            json!({"disable_mtu_discovery":true}),
            json!({"disable_path_mtu_discovery":false}),
            json!({"disable_mtu_discovery":null}),
            json!({"disable_path_mtu_discovery":"true"}),
            json!({"disable_mtu_discovery":true,"disable_path_mtu_discovery":true}),
        ]
        .into_iter()
        .enumerate()
        {
            let mut entry = json!({"type":proto,"server":format!("node-{i}.test"),"server_port":443,"tls":{"enabled":true},"uuid":"11111111-1111-4111-8111-111111111111","password":"secret"});
            entry
                .as_object_mut()
                .unwrap()
                .append(options.as_object_mut().unwrap());
            entries.push(entry);
        }
        let mut diagnostics = vec![];
        let nodes = parse_subscription_content_with_diagnostics(
            &Subscription::default(),
            &json!({"outbounds":entries}).to_string(),
            &mut diagnostics,
        )
        .unwrap();
        assert_eq!(nodes.len(), 2);
        assert!(nodes[0].outbound.quic().unwrap().disable_mtu_discovery);
        assert!(!nodes[1].outbound.quic().unwrap().disable_mtu_discovery);
        assert_eq!(diagnostics.len(), 3);
        assert!(
            diagnostics
                .iter()
                .all(|d| d.code == "malformed-subscription-entry")
        );
    }
}

#[test]
fn ech_sing_box_pem_and_discovery_are_isolated_per_entry() {
    use serde_json::json;
    let b64 = crate::test_support::VALID_ECH_CONFIG_B64;
    let begin = "-----BEGIN ECH CONFIGS-----";
    let end = "-----END ECH CONFIGS-----";
    let pem = format!("{begin}\r\n{b64}\r\n{end}");
    let mut entries = vec![];
    for (i,ech) in [
        json!({"enabled":true,"config":[begin,&b64[..20],&b64[20..],end],"query_server_name":"ignored"}),
        json!({"enabled":true,"config":pem}),json!({"enabled":true,"config":[]}),
        json!({"enabled":false,"config_path":"PRIVATE"}),
        json!({"enabled":true,"config_path":"PRIVATE","config":pem}),
        json!({"enabled":true,"query_server_name":"PRIVATE"}),json!({"enabled":true,"unknown":true}),
        json!({"enabled":true,"config":[begin,end]}),json!({"enabled":true,"config":[begin,1,end]}),
        json!({"enabled":true,"config":[begin,"Header: PRIVATE",b64,end]}),
        json!({"enabled":true,"config":[pem,pem]}),json!({"enabled":true,"config":[pem,"PRIVATE"]}),
        json!({"enabled":true,"config":[begin,"AA==",end]}),json!({"enabled":"true"}),
    ].into_iter().enumerate() {
        entries.push(json!({"type":"tuic","server":format!("e{i}.test"),"server_port":443,"uuid":"11111111-1111-4111-8111-111111111111","tls":{"enabled":true,"ech":ech}}));
    }
    for protocol in ["socks", "shadowsocks", "vmess"] {
        entries.push(json!({"type":protocol,"server":"bad.test","server_port":443,"method":"aes-128-gcm","password":"PRIVATE","uuid":"11111111-1111-4111-8111-111111111111","tls":{"enabled":false,"ech":{"enabled":true}}}));
    }
    let mut diagnostics = Vec::new();
    let nodes = parse_subscription_content_with_diagnostics(
        &Subscription::default(),
        &json!({"outbounds":entries}).to_string(),
        &mut diagnostics,
    )
    .unwrap();
    assert_eq!(nodes.len(), 4);
    for n in &nodes[..2] {
        assert!(n.tls().unwrap().ech_query_server_name.is_none());
        assert_eq!(n.tls().unwrap().ech_config.as_deref(), Some(b64));
    }
    assert!(nodes[2].tls().unwrap().uses_ech_discovery());
    assert!(!nodes[3].tls().unwrap().ech_enabled);
    assert_eq!(diagnostics.len(), entries.len() - 4);
    for (i, d) in diagnostics.iter().enumerate() {
        assert_eq!(d.code, "malformed-subscription-entry");
        assert_eq!(d.entry_index, Some(i + 5));
        assert!(!format!("{d:?}").contains("PRIVATE"));
    }
}

#[test]
fn ech_clash_activation_and_diagnostics() {
    use serde_json::json;
    let b64 = crate::test_support::VALID_ECH_CONFIG_B64;
    let wg = json!({"type":"wireguard","server":"t.test","port":51820,"private-key":wireguard_key(1),"public-key":wireguard_key(2),"ip":"10.0.0.2/24","mtu":1400});
    let mut entries = vec![wg.clone()];
    entries[0]["ech-opts"] = json!({"enable":false,"config":"PRIVATE"});
    for (i, (proto, options)) in [
        (
            "trojan",
            json!({"enable":true,"config":b64,"query-server-name":"ignored"}),
        ),
        ("trojan", json!({"enable":true})),
        ("socks5", json!({"enabled":true})),
        ("socks5", json!({"enable":true})),
        ("trojan", json!({"enable":true,"extra":1})),
        (
            "trojan",
            json!({"enable":true,"query-server-name":"PRIVATE"}),
        ),
        ("trojan", json!({"enable":true,"config":"AA=="})),
        ("trojan", json!({"enable":"true"})),
        ("trojan", json!({"enable":true,"config":1})),
    ]
    .into_iter()
    .enumerate()
    {
        entries.push(json!({"type":proto,"server":format!("n{i}.test"),"port":443,"password":"PRIVATE","ech-opts":options}));
    }
    let mut reality = json!({"type":"vless","server":"r.test","port":443,"uuid":"11111111-1111-4111-8111-111111111111","reality-opts":{"public-key":"key"},"ech-opts":{"enable":true}});
    entries.push(reality.clone());
    reality["tls"] = json!(false);
    entries.push(reality);
    for field in ["ech-opts", "disable_mtu_discovery"] {
        let mut bad = wg.clone();
        bad[field] = if field == "ech-opts" {
            json!({"enable":true})
        } else {
            json!(true)
        };
        entries.push(bad);
    }
    let mut diagnostics = Vec::new();
    let nodes = parse_subscription_content_with_diagnostics(
        &Subscription::default(),
        &json!({"proxies":entries}).to_string(),
        &mut diagnostics,
    )
    .unwrap();
    assert_eq!(nodes.len(), 5);
    assert_eq!(nodes[0].wireguard().unwrap().mtu, 1400);
    assert!(nodes[1].tls().unwrap().ech_query_server_name.is_none());
    assert_eq!(nodes[1].tls().unwrap().ech_config.as_deref(), Some(b64));
    assert!(nodes[2].tls().unwrap().uses_ech_discovery());
    assert!(nodes[4].tls().unwrap().ech_enabled && !nodes[4].uses_tls());
    assert_eq!(diagnostics.len(), 9);
    for (d, ordinal) in diagnostics.iter().zip([5, 6, 7, 8, 9, 10, 12, 13, 14]) {
        assert_eq!(d.entry_index, Some(ordinal));
        assert_eq!(
            d.code,
            if matches!(ordinal, 5 | 6 | 13 | 14) {
                "unsupported-subscription-entry"
            } else {
                "malformed-subscription-entry"
            }
        );
        assert!(!format!("{d:?}").contains("PRIVATE"));
    }
}

#[test]
fn explicit_ech_query_owners_survive_sibling_rejection_and_dedup_without_dns() {
    use serde_json::json;
    let names = [
        "OwNer.TEST",
        "other.test",
        "OWNER.test",
        "PRIVATE",
        "private..test",
        "127.0.0.1",
        "https://private.test",
        "private.123",
    ];
    let mut clash = Vec::new();
    let mut sing = Vec::new();
    let mut links = Vec::new();
    for (i, query) in names.into_iter().enumerate() {
        clash.push(json!({"type":"trojan","name":format!("entry{i}"),"server":"edge.test","port":443,"password":"p","ech-opts":{"enable":true,"query-server-name":query}}));
        sing.push(json!({"type":"trojan","tag":format!("entry{i}"),"server":"edge.test","server_port":443,"password":"p","tls":{"enabled":true,"ech":{"enabled":true,"query_server_name":query}}}));
        links.push(format!("trojan://p@edge.test:443?ech={query}#entry{i}"));
    }
    let mut bodies = vec![links.join("\n")];
    for v in [json!({"proxies":clash}), json!({"outbounds":sing})] {
        bodies.push(v.to_string());
        bodies.push(serde_yaml::to_string(&v).unwrap());
    }
    for body in bodies {
        let mut diagnostics = Vec::new();
        let nodes = parse_subscription_content_with_diagnostics(
            &Subscription::default(),
            &body,
            &mut diagnostics,
        )
        .unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].ech_query_name().as_deref(), Some("owner.test"));
        assert_eq!(nodes[1].ech_query_name().as_deref(), Some("other.test"));
        assert_ne!(nodes[0].id, nodes[1].id);
        assert_eq!(diagnostics.len(), names.len() - 2);
        assert_eq!(diagnostics[0].code, "duplicate-subscription-entry");
        for (i, d) in diagnostics[1..].iter().enumerate() {
            assert_eq!(d.code, "malformed-subscription-entry");
            assert_eq!(d.entry_index, Some(i + 4));
            assert!(!format!("{d:?}").to_ascii_lowercase().contains("private"));
        }
    }
}

#[test]
fn empty_ech_owner_is_absent_but_spaces_are_not_trimmed_by_adapters() {
    use serde_json::json;
    let values = ["", "   ", " owner.test ", "Owner.Test"];
    let clash = values.map(|owner| json!({"type":"trojan","server":"edge.test","port":443,"password":"p","ech-opts":{"enable":true,"query-server-name":owner}}));
    let sing = values.map(|owner| json!({"type":"trojan","server":"edge.test","server_port":443,"password":"p","tls":{"enabled":true,"ech":{"enabled":true,"query_server_name":owner}}}));
    for body in [json!({"proxies":clash}), json!({"outbounds":sing})] {
        let mut diagnostics = Vec::new();
        let nodes = parse_subscription_content_with_diagnostics(
            &Subscription::default(),
            &body.to_string(),
            &mut diagnostics,
        )
        .unwrap();
        assert_eq!(nodes.len(), 2);
        assert_eq!(nodes[0].ech_query_name().as_deref(), Some("edge.test"));
        assert!(nodes[0].tls().unwrap().ech_query_server_name.is_none());
        assert_eq!(nodes[1].ech_query_name().as_deref(), Some("owner.test"));
        assert_eq!(diagnostics.len(), 2);
        for (i, d) in diagnostics.iter().enumerate() {
            assert_eq!(d.entry_index, Some(i + 2));
            assert_eq!(d.code, "malformed-subscription-entry");
            assert_eq!(d.value, SafeValue::Ordinal(i + 2));
            assert!(!format!("{d:?}").contains("owner.test"));
        }
    }
}

#[test]
fn active_ech_on_plain_link_drops_only_that_entry() {
    assert_rejected_ech_url(
        "socks5://127.0.0.1:1080?ech=https%3A%2F%2Fprivate.test#bad\nsocks5://127.0.0.1:1081#ok",
        "ok",
    );
}
