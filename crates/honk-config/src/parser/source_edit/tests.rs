use super::*;
use crate::parser::{SourceLimits, parse_dae_sources};
use std::{path::PathBuf, sync::Arc};

fn managed_source(content: &str) -> super::super::LoadedConfig {
    parse_dae_sources(
        &[(PathBuf::from("main.dae"), Arc::from(content))],
        SourceLimits::default(),
        &mut Vec::new(),
    )
    .unwrap()
}

fn edit_first_subscription(
    loaded: &super::super::LoadedConfig,
    edit: &SubscriptionEdit<'_>,
) -> Result<Option<(String, crate::subscription::Subscription)>, SourceEditError> {
    edit_subscription_source(
        &loaded.sources[0],
        &loaded.config.subscriptions[0],
        &loaded.config.assets,
        edit,
    )
}

#[test]
fn literal_include_preserves_surrounding_bytes_and_round_trips() {
    let path = "extra/配置:a,b.dae";
    for newline in ["\n", "\r\n"] {
        for (input, expected) in [
            (
                "global {}\n# tail",
                "global {}\n# tail\ninclude {\n    'PATH'\n}\n",
            ),
            ("include {} # note\n", "include {\n    'PATH'\n} # note\n"),
            (
                "include {}\ninclude {\n 'old.dae' # keep\n}\n",
                "include {}\ninclude {\n 'old.dae' # keep\n    'PATH'\n}\n",
            ),
        ] {
            let source = managed_source(&input.replace('\n', newline));
            let edited = append_include_source(&source.sources[0], path).unwrap();
            assert_eq!(
                edited,
                expected.replace("PATH", path).replace('\n', newline)
            );
            let parsed = managed_source(&edited);
            let document = managed_document(&parsed.sources[0]).unwrap();
            let section = document
                .sections()
                .rfind(|s| s.header() == "include")
                .unwrap();
            let paths = super::super::parse_include_body(section, &parsed.sources[0].path).unwrap();
            let expected = if input.contains("old.dae") {
                vec!["old.dae", path]
            } else {
                vec![path]
            };
            assert_eq!(paths, expected);
        }
    }
    for c in [
        '*', '?', '[', ']', '\'', '"', '#', '{', '}', '\\', '\n', '\t', '\u{2003}',
    ] {
        assert!(!literal_include_path(&format!("a{c}b.dae")));
    }
}

#[test]
fn splices_keep_insertions_at_the_same_offset_in_request_order() {
    let mut edits = Splices::default();
    assert!(edits.is_empty());
    for (span, text) in [(1..2, "new"), (1..1, "first "), (1..1, "second ")] {
        edits.push((span, text.into())).unwrap();
    }
    assert!(!edits.is_empty());
    assert_eq!(edits.apply("(x)").unwrap(), "(first second new)");

    for invalid in [
        vec![(Range { start: 2, end: 1 }, "inverted")],
        vec![(0..2, "a"), (1..3, "b")],
        vec![(0..4, "past-end")],
    ] {
        let mut edits = Splices::default();
        for (span, text) in invalid {
            edits.push((span, text.into())).unwrap();
        }
        assert!(edits.apply("(x)").is_err());
    }
}

#[test]
fn subscription_edits_preserve_other_fields_comments_and_inherited_defaults() {
    let source = "assets { subscription { ua: 'inherited' } }\r\nsubscription {\r\n  old: {\r\n    url: 'https://example.test/feed'\r\n    ua: 'shadow'\r\n    ua: 'last' # keep the note\r\n    download_detour: direct\r\n    headers { X-Token: 'keep' }\r\n    enabled: true\r\n  }\r\n  next: 'https://other.test/' # sibling\r\n}\r\n";
    let loaded = managed_source(source);
    let edit = SubscriptionEdit {
        name: Some("new name"),
        user_agent: Some(None),
        update_interval: Some(0),
        cache: Some(false),
        ..Default::default()
    };
    let (output, target) = edit_first_subscription(&loaded, &edit).unwrap().unwrap();
    assert_eq!(target.user_agent.as_deref(), Some("inherited"));
    let expected = source
        .replace("old: {", "'new name': {")
        .replace("    ua: 'shadow'\r\n", "")
        .replace("ua: 'last'", "")
        .replace(
            "    enabled: true\r\n",
            "    enabled: true\r\n      interval: 0s\r\n      cache: false\r\n",
        );
    assert_eq!(output, expected);
    let scalar = "subscription {\r\n  feed: 'https://a.test/'('agent:A')# keep\r\n}\r\n";
    let loaded = managed_source(scalar);
    let (renamed, _) = edit_first_subscription(
        &loaded,
        &SubscriptionEdit {
            name: Some("renamed"),
            ..Default::default()
        },
    )
    .unwrap()
    .unwrap();
    assert_eq!(renamed, scalar.replace("feed:", "renamed:"));
    let (output, _) = edit_first_subscription(
        &loaded,
        &SubscriptionEdit {
            cache: Some(true),
            ..Default::default()
        },
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        output,
        "subscription {\r\n  feed: 'https://a.test/' {\r\n      ua: 'agent:A'\r\n      cache: true\r\n  } # keep\r\n}\r\n"
    );
}

#[test]
fn subscription_routes_override_and_clear_without_rewriting_siblings() {
    for newline in ["\n", "\r\n"] {
        let source = "assets { route: direct }\ngroup { East exit {} }\nsubscription {\n old: {\n  url: 'https://old.test/'\n  download_detour: routing # keep note\n }\n other: 'https://other.test/' # sibling\n}\n".replace('\n', newline);
        let loaded = managed_source(&source);
        for route in ["direct", "routing", "East exit"] {
            let created = append_subscription_source(
                &loaded.sources[0],
                "new",
                "https://new.test/",
                &SubscriptionOptions {
                    route: Some(route),
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(
                managed_source(&created).config.subscriptions[2].download_detour,
                route
            );
        }
        let (changed, _) = edit_first_subscription(
            &loaded,
            &SubscriptionEdit {
                route: Some(Some("East exit")),
                ..Default::default()
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            managed_source(&changed).config.subscriptions[0].download_detour,
            "East exit"
        );
        let (cleared, _) = edit_first_subscription(
            &managed_source(&changed),
            &SubscriptionEdit {
                route: Some(None),
                ..Default::default()
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(cleared, source.replace("download_detour: routing", ""));
        assert_eq!(
            managed_source(&cleared).config.subscriptions[0].download_detour,
            "direct"
        );
    }
}

#[test]
fn subscription_edits_require_unique_owned_declaration() {
    for text in [
        "subscription {\n a: 'https://one.test/'\n a: 'https://one.test/'\n}",
        "subscription {\n a: b: { url: 'https://example.test/sub' }\n}",
    ] {
        let loaded = managed_source(text);
        assert!(
            edit_first_subscription(
                &loaded,
                &SubscriptionEdit {
                    name: Some("updated"),
                    ..Default::default()
                },
            )
            .is_err()
        );
    }
    let loaded = parse_dae_sources(
        &[
            (
                PathBuf::from("main.dae"),
                Arc::from("include { 'child.dae' }"),
            ),
            (
                PathBuf::from("child.dae"),
                Arc::from("subscription { child: 'https://one.test/' }"),
            ),
        ],
        SourceLimits::default(),
        &mut Vec::new(),
    )
    .unwrap();
    assert!(
        edit_first_subscription(
            &loaded,
            &SubscriptionEdit {
                user_agent: Some(Some("ua")),
                ..Default::default()
            },
        )
        .unwrap()
        .is_none()
    );
}

#[test]
fn managed_appends_use_last_roots_and_preserve_literal_names_and_crlf() {
    let text = "include { 'child.dae' }\r\nnode {} # first\r\nsubscription {} # first\r\nnode {} # last\r\nsubscription {} # last\r\n# untouched\r\n";
    let loaded = managed_source(text);
    let name = "east's # }: node {";
    let edited = append_node_source(
        &loaded.sources[0],
        name,
        "socks5://127.0.0.1:1080#link-name",
    )
    .unwrap();
    assert_eq!(
        edited,
        text.replace(
            "node {} # last",
            "node {\r\n    \"east's # }: node {\": 'socks5://127.0.0.1:1080#link-name'\r\n} # last"
        )
    );
    let loaded = managed_source(&edited);
    assert_eq!(loaded.config.nodes[0].name, name);
    let edited = append_subscription_source(
        &loaded.sources[0],
        "paid # east",
        "https://example.test/sub?q=%2F#token",
        &SubscriptionOptions::default(),
    )
    .unwrap();
    assert_eq!(edited, loaded.sources[0].content.replace("subscription {} # last", "subscription {\r\n    'paid # east': 'https://example.test/sub?q=%2F#token'\r\n} # last"));
    let config = managed_source(&edited).config;
    assert_eq!(config.nodes.len(), 1);
    assert_eq!(config.subscriptions.len(), 1);
    assert_eq!(config.subscriptions[0].name, "paid # east");
    assert_eq!(
        config.subscriptions[0].url,
        "https://example.test/sub?q=%2F#token"
    );
}

#[test]
fn managed_appends_create_sections_after_unterminated_comments() {
    let loaded = managed_source("# preserved EOF comment");
    let edited = append_node_source(&loaded.sources[0], "node", "socks5://127.0.0.1:1080").unwrap();
    assert_eq!(
        edited,
        "# preserved EOF comment\nnode {\n    node: 'socks5://127.0.0.1:1080'\n}\n"
    );
    let loaded = managed_source(&edited);
    let edited = append_subscription_source(
        &loaded.sources[0],
        "provider",
        "https://example.test/sub",
        &SubscriptionOptions::default(),
    )
    .unwrap();
    let config = managed_source(&edited).config;
    assert_eq!(config.nodes[0].name, "node");
    assert_eq!(config.subscriptions[0].name, "provider");
    let loaded = managed_source(&edited);
    let edited = append_node_source(&loaded.sources[0], "mux", "socks5://127.0.0.1:1081").unwrap();
    assert!(edited.contains("    'mux': 'socks5://127.0.0.1:1081'\n"));
    assert_eq!(managed_source(&edited).config.nodes[1].name, "mux");
}

#[test]
fn managed_entries_write_bare_keys_and_delete_whole_lines() {
    for newline in ["\n", "\r\n"] {
        let text = format!(
            "node {{{newline}    a: 'socks5://127.0.0.1:1080'{newline}}}{newline}subscription {{{newline}    a: 'https://example.test/a'{newline}}}{newline}"
        );
        let loaded = managed_source(&text);
        let edited =
            append_node_source(&loaded.sources[0], "lab-1.b", "socks5://127.0.0.1:1081").unwrap();
        let loaded = managed_source(&edited);
        let edited = append_subscription_source(
            &loaded.sources[0],
            "lab_2",
            "https://example.test/b",
            &SubscriptionOptions::default(),
        )
        .unwrap();
        assert_eq!(
            edited,
            text.replace(
                "1080'",
                &format!("1080'{newline}    lab-1.b: 'socks5://127.0.0.1:1081'")
            )
            .replace(
                "test/a'",
                &format!("test/a'{newline}    lab_2: 'https://example.test/b'")
            )
        );
        let loaded = managed_source(&edited);
        let edited = remove_node_source(&loaded.sources[0], loaded.config.nodes[1].id)
            .unwrap()
            .unwrap();
        let loaded = managed_source(&edited);
        let edited = remove_subscription_source(
            &loaded.sources[0],
            &loaded.config.subscriptions[1],
            &loaded.config.assets,
        )
        .unwrap()
        .unwrap();
        assert_eq!(edited, text);
    }
}

#[test]
fn managed_appends_reject_injection_parse_skips_and_duplicate_identities() {
    let loaded = managed_source(
        "node { old: 'socks5://127.0.0.1:1080' }\nsubscription { old: 'https://example.test/old' }\n",
    );
    let source = &loaded.sources[0];
    for name in [
        "",
        " \t",
        "two'quotes\"",
        "trailing\\",
        "new\n}\nrouting { fallback: block }",
    ] {
        assert!(append_node_source(source, name, "socks5://127.0.0.1:1081").is_err());
        assert!(
            append_subscription_source(
                source,
                name,
                "https://example.test/new",
                &SubscriptionOptions::default()
            )
            .is_err()
        );
    }
    for link in [
        "unsupported://PRIVATE",
        "socks5://127.0.0.1:badport",
        "socks5://127.0.0.1:1081\nPRIVATE",
    ] {
        let error = append_node_source(source, "new", link).unwrap_err();
        assert!(!format!("{error:?} {error}").contains("PRIVATE"));
    }
    for url in [
        "file:///PRIVATE",
        "https://",
        "https://example.test/PRIVATE\n}",
        "https://example.test/two'quotes\"",
    ] {
        assert!(
            append_subscription_source(source, "new", url, &SubscriptionOptions::default())
                .is_err()
        );
    }
    assert!(append_node_source(source, "old", "socks5://127.0.0.1:1081").is_err());
    assert!(append_node_source(source, "new", "socks5://127.0.0.1:1080#different-name").is_err());
    assert!(
        append_subscription_source(
            source,
            "old",
            "https://example.test/new",
            &SubscriptionOptions::default()
        )
        .is_err()
    );
}

#[test]
fn managed_node_rejection_keeps_the_static_parser_reason() {
    let loaded = managed_source("node {}\n");
    let link = |extra: &str| {
        format!(
            "vless://00000000-0000-4000-8000-000000000001@example.test:443?type=xhttp&security=tls&extra={}",
            url::form_urlencoded::byte_serialize(extra.as_bytes()).collect::<String>()
        )
    };
    for (extra, reason) in [
        (
            r#"{"xPaddingBytes":"0-10","headers":{"X-Secret":"private-value"}}"#,
            "XHTTP xPaddingBytes must stay within 1-8192",
        ),
        (
            r#"{"scMaxEachPostBytes":0}"#,
            "XHTTP scMaxEachPostBytes must stay within 1-16777216",
        ),
        (
            r#"{"scMinPostsIntervalMs":"10-60001"}"#,
            "XHTTP scMinPostsIntervalMs must stay within 0-60000",
        ),
        (
            r#"{"headers":{"Host":"private-value"}}"#,
            "invalid or protocol-managed header",
        ),
    ] {
        let error = append_node_source(&loaded.sources[0], "edge", &link(extra)).unwrap_err();
        assert_eq!(error.reason, Some(reason), "{extra}");
    }
    let error = append_node_source(&loaded.sources[0], "", "socks5://127.0.0.1:1080").unwrap_err();
    assert_eq!(error.reason, None);
}

#[test]
fn managed_node_deletion_uses_normalized_identity_and_keeps_nested_siblings() {
    let declaration = "'display # name': 'vless://00000000-0000-0000-0000-000000000001@example.test:443?security=tls&flow=xtls-rprx-vision-udp443'";
    let text = format!(
        "include {{ 'child.dae' }}\r\nnode {{\r\n wrapper {{\r\n  {declaration}# keep this comment\r\n  other: 'socks5://127.0.0.1:1080' # sibling\r\n }}\r\n}}\r\n"
    );
    let loaded = managed_source(&text);
    let id = crate::node::Node::from_share_link("vless://00000000-0000-0000-0000-000000000001@example.test:443?security=tls&flow=xtls-rprx-vision#different-name").unwrap().id;
    assert_eq!(loaded.config.nodes[0].id, id);
    let edited = remove_node_source(&loaded.sources[0], id).unwrap().unwrap();
    assert_eq!(edited, text.replace(declaration, ""));
    let loaded = managed_source(&edited);
    assert_eq!(loaded.config.nodes.len(), 1);
    assert_eq!(loaded.config.nodes[0].name, "other");
    assert!(
        remove_node_source(&loaded.sources[0], id)
            .unwrap()
            .is_none()
    );
}

#[test]
fn managed_chains_keep_order_and_remove_only_the_unique_declaration() {
    let text = "node {\r\n    old: a -> b # keep\r\n}\r\n";
    let loaded = managed_source(text);
    let source = &loaded.sources[0];
    let hops = ["front: east".into(), "land -> west".into()];
    assert!(append_chain_node_source(source, "old", &hops).is_err());
    assert!(append_chain_node_source(source, "", &hops).is_err());
    assert!(append_chain_node_source(source, "via", &hops[..1]).is_err());
    let five_hops = ["a", "b", "c", "d", "e"].map(String::from);
    assert!(append_chain_node_source(source, "via", &five_hops).is_err());
    let invalid_hops = ["a".into(), "b\n}".into()];
    assert!(append_chain_node_source(source, "via", &invalid_hops).is_err());
    let edited = append_chain_node_source(source, "via", &hops).unwrap();
    let loaded = managed_source(&edited);
    let node = loaded
        .config
        .nodes
        .iter()
        .find(|node| node.name == "via")
        .unwrap();
    assert_eq!(node.chain_hops(), Some(hops.as_slice()));
    let source = &loaded.sources[0];
    assert!(
        remove_chain_node_source(source, "old", &hops)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        remove_chain_node_source(source, "via", &hops)
            .unwrap()
            .as_deref(),
        Some(text)
    );
    let doubled = managed_source("node {\n via: a -> b\n via: a -> b\n}\n");
    assert!(
        remove_chain_node_source(&doubled.sources[0], "via", &["a".into(), "b".into()]).is_err()
    );
}

#[test]
fn managed_subscription_options_write_a_block_that_reads_back_and_deletes_whole() {
    for newline in ["\n", "\r\n"] {
        let text =
            format!("subscription {{{newline}    a: 'https://example.test/a'{newline}}}{newline}");
        let loaded = managed_source(&text);
        let options = SubscriptionOptions {
            update_interval: Some(3600),
            user_agent: Some("east's agent/1.0"),
            cache: Some(false),
            ..Default::default()
        };
        let edited =
            append_subscription_source(&loaded.sources[0], "b", "https://example.test/b", &options)
                .unwrap();
        assert_eq!(
            edited,
            text.replace(
                "a'",
                &format!(
                    "a'{newline}    b: 'https://example.test/b' {{{newline}        ua: \"east's agent/1.0\"{newline}        interval: 3600s{newline}        cache: false{newline}    }}"
                )
            )
        );
        let loaded = managed_source(&edited);
        let [first, added] = loaded.config.subscriptions.as_slice() else {
            panic!("two subscriptions");
        };
        assert!(first.cache);
        assert_eq!(first.update_interval, 86400);
        assert_eq!(added.name, "b");
        assert_eq!(added.url, "https://example.test/b");
        assert_eq!(added.user_agent.as_deref(), Some("east's agent/1.0"));
        assert_eq!(added.update_interval, 3600);
        assert!(!added.cache);
        let removed = remove_subscription_source(&loaded.sources[0], added, &loaded.config.assets)
            .unwrap()
            .unwrap();
        assert_eq!(removed, text);
        let manual = SubscriptionOptions {
            update_interval: Some(0),
            ..Default::default()
        };
        let edited =
            append_subscription_source(&loaded.sources[0], "c", "https://example.test/c", &manual)
                .unwrap();
        let config = managed_source(&edited).config;
        assert_eq!(config.subscriptions[2].update_interval, 0);
        assert!(config.subscriptions[2].cache);
        assert!(config.subscriptions[2].user_agent.is_none());
    }
    let loaded = managed_source("");
    let control = SubscriptionOptions {
        user_agent: Some("agent\r\nX-Injected: 1"),
        ..Default::default()
    };
    assert!(
        append_subscription_source(&loaded.sources[0], "d", "https://example.test/d", &control)
            .is_err()
    );
    let existing = managed_source("subscription {\n    sub: 'https://example.test/sub'\n}\n");
    assert!(
        edit_first_subscription(
            &existing,
            &SubscriptionEdit {
                name: Some("   "),
                ..Default::default()
            },
        )
        .is_err()
    );
}

#[test]
fn managed_subscription_options_equal_to_built_in_defaults_override_assets() {
    let text = "subscription {\n    a: 'https://example.test/a'\n}\nassets {\n    subscription {\n        ua: 'clash.meta'\n        interval: 3600s\n        cache: false\n    }\n}\n";
    let loaded = managed_source(text);
    let options = SubscriptionOptions {
        update_interval: Some(86400),
        user_agent: None,
        cache: Some(true),
        ..Default::default()
    };
    let edited =
        append_subscription_source(&loaded.sources[0], "b", "https://example.test/b", &options)
            .unwrap();
    assert!(
        edited.contains(
            "    b: 'https://example.test/b' {\n        interval: 86400s\n        cache: true\n    }"
        ),
        "{edited}"
    );
    let config = managed_source(&edited).config;
    let [first, added] = config.subscriptions.as_slice() else {
        panic!("two subscriptions");
    };
    assert_eq!(first.update_interval, 3600);
    assert!(!first.cache);
    assert_eq!(added.update_interval, 86400);
    assert!(added.cache);
    assert_eq!(added.user_agent.as_deref(), Some("clash.meta"));
}

#[test]
fn managed_subscription_deletion_matches_fetch_identity_not_parser_uuid() {
    let declaration = "'same # name': 'https://example.test/sub'('agent:A')";
    let text = format!(
        "subscription {{\r\n wrapper {{\r\n  {declaration}# keep\r\n  'same # name': 'https://example.test/sub'('agent:B') # sibling\r\n }}\r\n}}\r\n"
    );
    let loaded = managed_source(&text);
    let mut subscription = loaded.config.subscriptions[0].clone();
    subscription.id = uuid::Uuid::nil();
    subscription.node_count = 100;
    subscription.update_interval = 17;
    let edited =
        remove_subscription_source(&loaded.sources[0], &subscription, &loaded.config.assets)
            .unwrap()
            .unwrap();
    assert_eq!(edited, text.replace(declaration, ""));
    let remaining = managed_source(&edited);
    assert_eq!(remaining.config.subscriptions.len(), 1);
    assert_eq!(
        remaining.config.subscriptions[0].user_agent.as_deref(),
        Some("agent:B")
    );
    assert!(
        remove_subscription_source(
            &remaining.sources[0],
            &subscription,
            &remaining.config.assets
        )
        .unwrap()
        .is_none()
    );
    subscription.user_agent = Some("agent:B".into());
    subscription
        .headers
        .push(crate::subscription::SubscriptionHeader {
            key: "X-Fetch".into(),
            value: "different".into(),
        });
    assert!(
        remove_subscription_source(
            &remaining.sources[0],
            &subscription,
            &remaining.config.assets
        )
        .unwrap()
        .is_none()
    );
}

#[test]
fn managed_subscription_deletion_owns_blocks_but_not_legacy_wrapper_headers() {
    let declaration =
        "'paid # tag': {\n wrapper { url: 'https://example.test/sub' }\n interval: 30s\n}";
    let text = format!(
        "subscription {{\n {declaration} # keep\n empty: {{}} sibling: {{ url: 'https://example.test/other' }}\n}}\n"
    );
    let loaded = managed_source(&text);
    let mut subscription = loaded.config.subscriptions[0].clone();
    subscription.user_agent = Some(String::new());
    let edited =
        remove_subscription_source(&loaded.sources[0], &subscription, &loaded.config.assets)
            .unwrap()
            .unwrap();
    assert_eq!(edited, text.replace(declaration, ""));
    let loaded = managed_source(&edited);
    assert_eq!(
        loaded
            .config
            .subscriptions
            .iter()
            .map(|sub| sub.name.as_str())
            .collect::<Vec<_>>(),
        ["empty", "sibling"]
    );
    let edited = remove_subscription_source(
        &loaded.sources[0],
        &loaded.config.subscriptions[0],
        &loaded.config.assets,
    )
    .unwrap()
    .unwrap();
    assert_eq!(edited, loaded.sources[0].content.replace("empty: {}", ""));
    assert_eq!(
        managed_source(&edited).config.subscriptions[0].name,
        "sibling"
    );
    let legacy =
        managed_source("subscription {\n a: b: {\n url: 'https://example.test/sub'\n }\n}\n");
    assert!(
        remove_subscription_source(
            &legacy.sources[0],
            &legacy.config.subscriptions[0],
            &legacy.config.assets
        )
        .is_err()
    );
}

#[test]
fn managed_deletion_rejects_duplicate_declarations_and_never_edits_includes() {
    let text = "node {\n one: 'socks5://127.0.0.1:1080'\n two: 'socks5://127.0.0.1:1080'\n}\nsubscription {\n same: 'https://example.test/sub'\n same: 'https://example.test/sub'\n}\n";
    let loaded = managed_source(text);
    assert!(remove_node_source(&loaded.sources[0], loaded.config.nodes[0].id).is_err());
    assert!(
        remove_subscription_source(
            &loaded.sources[0],
            &loaded.config.subscriptions[0],
            &loaded.config.assets
        )
        .is_err()
    );
    let sources = parse_dae_sources(
        &[
            (
                PathBuf::from("main.dae"),
                Arc::from("include { 'child.dae' }"),
            ),
            (PathBuf::from("child.dae"), Arc::from(text)),
        ],
        SourceLimits::default(),
        &mut Vec::new(),
    )
    .unwrap();
    assert!(
        remove_node_source(&sources.sources[0], sources.config.nodes[0].id)
            .unwrap()
            .is_none()
    );
    assert!(
        remove_subscription_source(
            &sources.sources[0],
            &sources.config.subscriptions[0],
            &sources.config.assets
        )
        .unwrap()
        .is_none()
    );
}

#[test]
fn managed_subscription_deletion_inherits_assets_declared_in_an_include() {
    let sources = parse_dae_sources(
        &[
            (
                PathBuf::from("main.dae"),
                Arc::from(
                    "include { 'assets.dae' }\nsubscription {\n feed: 'https://example.test/sub'\n}\n",
                ),
            ),
            (
                PathBuf::from("assets.dae"),
                Arc::from("assets {\n subscription {\n ua: 'agent:A'\n }\n}\n"),
            ),
        ],
        SourceLimits::default(),
        &mut Vec::new(),
    )
    .unwrap();
    let subscription = &sources.config.subscriptions[0];
    assert_eq!(subscription.user_agent.as_deref(), Some("agent:A"));
    let edited =
        remove_subscription_source(&sources.sources[0], subscription, &sources.config.assets)
            .unwrap()
            .unwrap();
    assert!(!edited.contains("feed:"));
}

#[test]
fn exact_group_edit_preserves_crlf_comments_includes_and_last_winners() {
    let main = "include { 'child.dae' }\r\ngroup { G { policy: fallback } }\r\n";
    let child = "# untouched\r\ngroup {\r\n  G {\r\n    policy: 'fallback' # old\r\n    policy: \"urltest\" # winner\r\n    tolerance: 4\r\n    tolerance: 9 # repeated\r\n  }\r\n}\r\n";
    let loaded = parse_dae_sources(
        &[
            (PathBuf::from("main.dae"), Arc::from(main)),
            (PathBuf::from("child.dae"), Arc::from(child)),
        ],
        SourceLimits::default(),
        &mut Vec::new(),
    )
    .unwrap();
    assert_eq!(
        SourceIndex::build(&loaded.sources).unwrap().groups["G"].source_index,
        1
    );
    let edited = edit_group_source(
        &loaded.sources[1],
        "G",
        &[
            (GroupField::Policy, Some("selector".into())),
            (GroupField::Tolerance, None),
            (GroupField::Final, Some("block".into())),
        ],
        None,
    )
    .unwrap();
    assert_eq!(
        edited,
        child
            .replace("\"urltest\"", "\"selector\"")
            .replace("    tolerance: 4\r\n", "")
            .replace("tolerance: 9", "")
            .replace("  }\r\n}", "      final: 'block'\r\n  }\r\n}")
    );
    let config = crate::parser::parse_dae_config(&edited).unwrap();
    assert_eq!(config.groups[0].policy, crate::node::GroupPolicy::Selector);
    assert_eq!(loaded.sources[0].content.as_ref(), main);
    let empty = parse_dae_sources(
        &[(PathBuf::from("empty.dae"), Arc::from("group { G {} }"))],
        SourceLimits::default(),
        &mut Vec::new(),
    )
    .unwrap();
    let added = edit_group_source(
        &empty.sources[0],
        "G",
        &[(GroupField::Final, Some("block".into()))],
        None,
    )
    .unwrap();
    assert_eq!(
        crate::parser::parse_dae_config(&added).unwrap().groups[0]
            .final_outbound
            .as_deref(),
        Some("block")
    );

    let text = "# Old is data\r\ngroup {\r\n Old {}\r\n Parent {\r\n  filter: group('east, Old | west', Old) # Old stays\r\n  default: 'Old'\r\n  final: Old\r\n  exit: \"Old\"\r\n }\r\n Other {\r\n  filter: name('Old')\r\n  default: Old\r\n }\r\n}\r\nrouting {\r\n domain(full:Old) -> Old(must) # Old\r\n dport(53) -> direct(mark: 1, must)\r\n fallback: Old\r\n}\r\ndns { upstream { Old: 'udp://127.0.0.1:53' outbound: 'Old' } }\r\nsubscription { feed: 'https://example.test/Old' { route: Old } }\r\n";
    assert!(GroupRename::new("Old", "incomplete {").is_err());
    let rewritten = GroupRename::new("Old", "New")
        .unwrap()
        .edit(&managed_source(text).sources[0])
        .unwrap()
        .unwrap();
    let expected = text
        .replace(" Old {}", " New {}")
        .replace("'east, Old | west', Old)", "'east, New | west', New)")
        .replace("default: 'Old'", "default: 'New'")
        .replace("final: Old", "final: New")
        .replace("exit: \"Old\"", "exit: \"New\"")
        .replace("-> Old(must)", "-> New(must)")
        .replace("fallback: Old", "fallback: New")
        .replace("outbound: 'Old'", "outbound: 'New'")
        .replace("route: Old", "route: New");
    assert_eq!(rewritten.content, expected);
    assert!(!rewritten.native_settings_changed);
    let marked = "group { direct(mark: 7) {} }\nrouting { dport(81) -> direct(mark: 7) }\n";
    let changed = GroupRename::new("direct(mark: 7)", "renamed")
        .unwrap()
        .edit(&managed_source(marked).sources[0])
        .unwrap()
        .unwrap();
    assert_eq!(
        changed.content,
        "group { renamed {} }\nrouting { dport(81) -> direct(mark: 7) }\n"
    );
}

#[test]
fn group_check_url_edits_add_replace_and_remove_quoted_values() {
    let parse = |text: &str| {
        parse_dae_sources(
            &[(PathBuf::from("main.dae"), Arc::from(text))],
            SourceLimits::default(),
            &mut Vec::new(),
        )
        .unwrap()
    };
    let check_url = |text: &str| {
        crate::parser::parse_dae_config(text).unwrap().groups[0]
            .check_url
            .clone()
    };
    let url = "https://example.test/generate_204?a=1#x";
    let empty = "group {\n  G {\n    policy: urltest\n  }\n}\n";
    let added = edit_group_source(
        &parse(empty).sources[0],
        "G",
        &[(GroupField::CheckUrl, Some(url.into()))],
        None,
    )
    .unwrap();
    assert_eq!(
        added,
        empty.replace("  }\n}", &format!("      check_url: '{url}'\n  }}\n}}"))
    );
    assert_eq!(check_url(&added).as_deref(), Some(url));
    let quoted =
        "group {\n  G {\n    policy: urltest\n    check_url: \"http://old.test/\" # kept\n  }\n}\n";
    let apostrophe = "http://example.test/it's";
    let replaced = edit_group_source(
        &parse(quoted).sources[0],
        "G",
        &[(GroupField::CheckUrl, Some(apostrophe.into()))],
        None,
    )
    .unwrap();
    assert_eq!(replaced, quoted.replace("http://old.test/", apostrophe));
    assert_eq!(check_url(&replaced).as_deref(), Some(apostrophe));
    let removed = edit_group_source(
        &parse(quoted).sources[0],
        "G",
        &[(GroupField::CheckUrl, None)],
        None,
    )
    .unwrap();
    assert_eq!(
        removed,
        quoted.replace("check_url: \"http://old.test/\"", "")
    );
    assert_eq!(check_url(&removed), None);
}

#[test]
fn group_scalars_keep_inheritance_and_icons_keep_exact_values() {
    for icon in [
        "https://example.test/icon.svg?q=%2F",
        "data:image/svg+xml,%3Csvg/%3E",
    ] {
        let config = crate::parser::parse_dae_config(&format!("group {{\n inherited {{ policy: urltest }}\n explicit {{\n policy: urltest\n tolerance: 7\n idle_timeout: 0\n interrupt_connections: true\n icon: '{icon}'\n }}\n}}\nglobal {{ check_tolerance: 123ms }}")).unwrap();
        assert_eq!(config.groups[0].tolerance, 123);
        assert_eq!(config.groups[1].tolerance, 7);
        assert_eq!(config.groups[1].idle_timeout, Some(0));
        assert!(config.groups[1].interrupt_connections);
        assert_eq!(config.groups[1].icon.as_deref(), Some(icon));
        config.validate_detailed().unwrap();
    }
    for icon in [
        "javascript:PRIVATE",
        "https://PRIVATE@example.test/icon",
        "/PRIVATE/icon",
        "data:PRIVATE",
        &format!("https://example.test/{}", "x".repeat(2048)),
    ] {
        let error = crate::parser::parse_dae_config_with_detailed_diagnostics(
            &format!("group {{ G {{ icon: '{icon}' }} }}"),
            &mut Vec::new(),
        )
        .unwrap_err();
        assert!(!format!("{error:?}").contains("PRIVATE"));
        let config = crate::Config {
            groups: vec![crate::node::Group {
                name: "G".into(),
                icon: Some(icon.into()),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(config.validate_detailed().is_err());
        assert!(config.validate_assembled().is_err());
    }
    for (setting, path) in [
        ("tolerance: -1", "groups[2].tolerance"),
        ("idle_timeout: 1.5", "groups[2].idle_timeout"),
        (
            "interrupt_connections: maybe",
            "groups[2].interrupt_connections",
        ),
        ("icon { ignored: value }", "groups[2].icon"),
        ("icon: 'data:x'", "groups[2].icon"),
    ] {
        let error = crate::parser::parse_dae_config_with_detailed_diagnostics(
            &format!("group {{ F {{}} G {{ {setting} }} }}"),
            &mut Vec::new(),
        )
        .unwrap_err();
        assert_eq!(error.diagnostic.setting.to_string(), path, "{setting}");
    }
}

#[test]
fn listener_secrets_strip_and_restore_by_span() {
    let main = "include { 'child.dae' }\nglobal { log_level: info }\nexperimental {\n    native_api {\n        enabled: true\n        secret: 'first-native-token'\n        secret: \"override-native-token\" # kept comment\n    }\n    clash_api {\n        external_controller: '127.0.0.1:9090'\n        secret: \"clash token with spaces\"\n    }\n}\n";
    let child = "experimental { native_api { secret: final-native-token } }";
    let inputs = |main: &str, child: &str| {
        parse_dae_sources(
            &[
                (PathBuf::from("main.dae"), Arc::from(main)),
                (PathBuf::from("child.dae"), Arc::from(child)),
            ],
            SourceLimits::default(),
            &mut Vec::new(),
        )
        .unwrap()
    };
    let original = inputs(main, child);
    let native = original.config.experimental.native_api.secret.clone();
    let clash = original.config.experimental.clash_api.secret.clone();
    assert_eq!(
        (native.as_str(), clash.as_str()),
        ("final-native-token", "clash token with spaces")
    );

    let stripped_main = strip_listener_secrets(main).unwrap();
    let stripped_child = strip_listener_secrets(child).unwrap();
    for text in [&stripped_main, &stripped_child] {
        assert!(!text.contains("token"));
    }
    assert!(stripped_main.contains("# kept comment"));
    let stripped = inputs(&stripped_main, &stripped_child);
    assert!(
        stripped
            .sources
            .iter()
            .all(|source| !source.contains_api_secret)
    );
    let mut resupplied = stripped.config.clone();
    resupplied.experimental.native_api.secret = native.clone();
    resupplied.experimental.clash_api.secret = clash.clone();
    assert_eq!(resupplied, original.config);

    let inlined = inline_sources(&original.sources).unwrap();
    assert!(!inlined.contains("include"));
    assert_eq!(
        crate::parser::parse_dae_config(&inlined).unwrap(),
        original.config
    );

    let restored =
        restore_listener_secrets(&inline_sources(&stripped.sources).unwrap(), &native, &clash)
            .unwrap();
    assert_eq!(
        crate::parser::parse_dae_config(&restored).unwrap(),
        original.config
    );
    assert!(restore_listener_secrets(main, &native, &clash).is_err());
}

#[test]
fn restored_listener_secrets_preserve_quotes_and_backslashes() {
    for secret in [
        r#"abc'def"ghi"#,
        r"trailing\",
        r"trailing\\",
        r#"abc\'def\"ghi"#,
        r#"abc'def"ghi#suffix"#,
    ] {
        let original = format!(
            "global {{ log_level: debug }}\nexperimental {{\n native_api {{\n  enabled: true\n  secret: {secret}\n }}\n clash_api {{\n  secret: {secret}\n }}\n}}\n"
        );
        let expected = crate::parser::parse_dae_config(&original).unwrap();
        expected.validate_detailed().unwrap();
        assert_eq!(expected.experimental.native_api.secret, secret);
        assert_eq!(expected.experimental.clash_api.secret, secret);
        let restored =
            restore_listener_secrets(&strip_listener_secrets(&original).unwrap(), secret, secret)
                .unwrap();
        assert_eq!(
            crate::parser::parse_dae_config(&restored).unwrap(),
            expected
        );
    }
    let content = "experimental { native_api {} clash_api {} }\n";
    for secret in [
        "abc'def\"ghi\nrecord_flows: false",
        "abc'def\"ghi\r}",
        "abc'def\"ghi\0",
        r#"abc'def"ghi } } global { log_level: error }"#,
        r#"abc'def"ghi {}"#,
        r#"abc'def"ghi # truncated"#,
        r#"abc'def"ghi "#,
    ] {
        assert!(restore_listener_secrets(content, secret, "").is_err());
        assert!(restore_listener_secrets(content, "", secret).is_err());
    }
}

#[test]
fn listener_secret_values_are_visited_unquoted_and_unparsable_sources_fail() {
    let content = "experimental {\n    native_api {\n        secret: 'first token'\n        secret: \"quoted\\\"token\" # comment\n        secret: bare-token\n    }\n    clash_api { secret: clash-token }\n}\nglobal { log_level: info }\n";
    let loaded = managed_source(content);
    let mut values = Vec::new();
    visit_listener_secret_values(&loaded.sources[0], |api, value| {
        values.push((api.to_owned(), value.to_owned()))
    })
    .unwrap();
    assert_eq!(
        values,
        [
            ("native_api", "first token"),
            ("native_api", "quoted\\\"token"),
            ("native_api", "bare-token"),
            ("clash_api", "clash-token"),
        ]
        .map(|(api, value)| (api.to_owned(), value.to_owned()))
    );
    let mut broken = loaded.sources[0].clone();
    broken.content = Arc::from("experimental { native_api { secret: 'unfinished\n");
    let mut visited = false;
    assert!(visit_listener_secret_values(&broken, |_, _| visited = true).is_err());
    assert!(!visited);
}

#[test]
fn restored_secret_in_a_compact_block_parses() {
    let restored = restore_listener_secrets(
        "experimental { native_api { enabled: true } }\n",
        "compact-native-token",
        "",
    )
    .unwrap();
    let config = crate::parser::parse_dae_config(&restored).unwrap();
    assert!(config.experimental.native_api.enabled);
    assert_eq!(
        config.experimental.native_api.secret,
        "compact-native-token"
    );
}

#[test]
fn routing_positions_follow_parser_ordinals_across_includes() {
    let first = "routing {\r\n # not a rule\r\n domain(\r\n 'example.test'\r\n ) -> direct\r\n fallback: direct\r\n}\r\n";
    let second = "routing {\n ignored\n dport(443) -> block\n fallback: block\n}\n";
    let loaded = parse_dae_sources(
        &[
            (PathBuf::from("main.dae"), Arc::from(first)),
            (PathBuf::from("child.dae"), Arc::from(second)),
        ],
        SourceLimits::default(),
        &mut Vec::new(),
    )
    .unwrap();
    let index = SourceIndex::build(&loaded.sources).unwrap().routing;
    assert_eq!(index.rules.len(), loaded.config.routing.rules.len());
    fn summary(loc: &RuleSourceLocation) -> (usize, usize, usize, &str) {
        (
            loc.location.source_index,
            loc.location.span.start_line,
            loc.location.span.start_column,
            loc.expression.as_str(),
        )
    }
    assert_eq!(
        summary(&index.rules[0]),
        (0, 3, 2, "domain( 'example.test')")
    );
    assert_eq!(summary(&index.rules[1]), (1, 3, 2, "dport(443)"));
    assert_eq!(
        summary(index.fallback.as_ref().unwrap()),
        (1, 4, 2, "fallback: block")
    );
}

#[test]
fn group_rename_handles_multiline_must_and_rejects_unquotable_names() {
    assert!(GroupRename::new("old", "a'\"b").is_err());
    let rename = GroupRename::new("old", "fresh").unwrap();
    for (content, default_must, kept) in [
        (
            "group {\n old { filter: name(n) }\n}\nrouting {\n dport(443) -> old(must\n )\n fallback: old\n}\n",
            false,
            &[][..],
        ),
        (
            "group {\n old { filter: name(n) }\n}\nrouting {\n dport(443) -> old(must # (comment)\n )\n fallback: old(must # (tail)\n )\n}\n",
            true,
            &["# (comment)", "# (tail)"][..],
        ),
    ] {
        let renamed = rename
            .edit(&managed_source(content).sources[0])
            .unwrap()
            .unwrap();
        for fragment in kept {
            assert!(renamed.content.contains(fragment));
        }
        let reparsed = crate::parser::parse_dae_config(&renamed.content).unwrap();
        assert_eq!(reparsed.groups[0].name, "fresh");
        assert_eq!(reparsed.routing.rules[0].outbound.as_str(), "fresh");
        assert!(reparsed.routing.rules[0].must);
        assert_eq!(reparsed.routing.default_outbound, "fresh");
        assert_eq!(reparsed.routing.default_must, default_must);
    }
}

#[test]
fn append_group_preserves_source_and_literal_member_filters() {
    let old = "group { Old {} } # keep\r\nrouting { fallback: Old }\r\n";
    let loaded = managed_source(old);
    let src = &loaded.sources[0];
    let fields = [
        (GroupField::Policy, "selector".into()),
        (GroupField::Default, "one node".into()),
    ];
    let members = [
        StaticGroupMember::Node("one node"),
        StaticGroupMember::Group("Old"),
    ];
    let edited = src
        .append_group_source("New group", &fields, &members)
        .unwrap();
    assert!(edited.contains("# keep\r\nrouting { fallback: Old }\r\n"));
    assert!(!edited.replace("\r\n", "").contains('\n'));
    let config = managed_source(&edited).config;
    assert_eq!(config.groups.len(), 2);
    let new = &config.groups[1];
    assert_eq!(new.name, "New group");
    assert_eq!(new.default.as_deref(), Some("one node"));
    assert_eq!(new.groups, ["Old"]);
    assert_eq!(new.filters, ["name('one node')"]);
    for name in ["two {} broken", "must_rules", "asis", "must_direct"] {
        assert!(src.append_group_source(name, &fields, &members).is_err());
    }
    assert!(src.append_group_source("Empty", &fields, &[]).is_err());
}

fn slice_span(text: &str, span: SourceSpan) -> &str {
    let offset = |line: usize, column: usize| {
        text.split_inclusive('\n')
            .take(line - 1)
            .map(str::len)
            .sum::<usize>()
            + column
            - 1
    };
    &text[offset(span.start_line, span.start_column)..offset(span.end_line, span.end_column)]
}

#[test]
fn implicit_fallback_anchors_are_zero_width_at_the_winning_close() {
    let first = "include { 'extra.dae' }\r\nrouting { domain(\r\n '中文.test'\r\n ) -> direct }\r\ndns { routing { request { fallback: asis } } }";
    let second = "group { 中文 {} } routing {}\r\ndns { routing { response {} request { fallback: reject } } }";
    let loaded = parse_dae_sources(
        &[
            ("main.dae".into(), Arc::from(first)),
            ("extra.dae".into(), Arc::from(second)),
        ],
        SourceLimits::DEFAULT,
        &mut Vec::new(),
    )
    .unwrap();
    let index = SourceIndex::build(&loaded.sources).unwrap();
    assert_eq!(
        slice_span(first, index.routing.rules[0].location.span),
        "domain(\r\n '中文.test'\r\n ) -> direct"
    );
    for (list, section) in [
        (&index.routing, "routing {}"),
        (&index.dns_response, "response {}"),
    ] {
        assert!(list.fallback.is_none());
        let anchor = list.fallback_anchor.unwrap();
        assert_eq!(anchor.source_index, 1);
        assert_eq!(slice_span(second, anchor.section_span), section);
        assert_eq!(slice_span(second, anchor.insert_at), "");
        assert_eq!(
            anchor.insert_at.start_column + 1,
            anchor.section_span.end_column
        );
    }
    assert!(index.dns_request.fallback_anchor.is_none());
    let fallback = index.dns_request.fallback.unwrap().location;
    assert_eq!(fallback.source_index, 1);
    assert_eq!(slice_span(second, fallback.span), "fallback: reject");
    assert!(
        SourceIndex::build(&managed_source("global {}").sources)
            .unwrap()
            .routing
            .fallback_anchor
            .is_none()
    );
}

#[test]
fn upstream_and_subscription_positions_follow_semantic_declarations() {
    let first = "include { 'child.dae' }\r\nassets { subscription { ua: 'inherited' } }\r\ndns { upstream { r: 'udp://192.0.2.1' } }\r\ngroup { G {} }\r\nsubscription {\r\n dup: 'https://first.test'\r\n a: b: {\r\n child: 'http://two.test'( legacy ua )\r\n }\r\n}";
    let second = "group { G { policy: selector } }\r\ndns { upstream { r: 'https://user:password@dns.test:8443/private?q=secret' -> direct } }\r\nsubscription { dup: 'https://second.test' {\r\n ua: old\r\n ua: '中文 agent'\r\n} }";
    let loaded = parse_dae_sources(
        &[
            ("main.dae".into(), Arc::from(first)),
            ("child.dae".into(), Arc::from(second)),
        ],
        SourceLimits::DEFAULT,
        &mut Vec::new(),
    )
    .unwrap();
    let index = SourceIndex::build(&loaded.sources).unwrap();
    let group = index.groups["G"];
    assert_eq!(group.source_index, 1);
    assert_eq!(slice_span(second, group.span), "G { policy: selector }");
    let (location, display) = &index.upstreams["r"];
    assert_eq!(location.source_index, 1);
    assert_eq!(
        slice_span(second, location.span),
        "r: 'https://user:password@dns.test:8443/private?q=secret' -> direct"
    );
    assert_eq!(
        serde_json::json!(display),
        serde_json::json!({"scheme":"https","host":"dns.test","port":8443,"path_present":true})
    );
    let rows = index
        .subscriptions
        .iter()
        .map(|row| {
            let text = &loaded.sources[row.declaration.source_index].content;
            (
                slice_span(text, row.declaration.span),
                row.ua_span.map(|span| slice_span(text, span)),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        rows,
        [
            ("dup: 'https://first.test'", None),
            ("a: b:", None),
            ("child: 'http://two.test'( legacy ua )", Some(" legacy ua ")),
            (
                "dup: 'https://second.test' {\r\n ua: old\r\n ua: '中文 agent'\r\n}",
                Some("'中文 agent'")
            )
        ]
    );
    assert_eq!(
        loaded.config.subscriptions[0].user_agent.as_deref(),
        Some("inherited")
    );
}

#[test]
fn affinity_source_edits_preserve_quotes_and_restore_the_default() {
    for quote in ['\'', '"'] {
        let mut text = if quote == '"' {
            "group { G {\n tcp_udp_affinity: \"true\"\n} }\n"
        } else {
            "group { G {} }\n"
        }
        .to_owned();
        for value in [Some(false), Some(true), None] {
            let loaded = managed_source(&text);
            text = edit_group_source(
                &loaded.sources[0],
                "G",
                &[(GroupField::TcpUdpAffinity, value.map(|v| v.to_string()))],
                None,
            )
            .unwrap();
            if let Some(v) = value {
                assert!(
                    text.contains(&format!("tcp_udp_affinity: {quote}{v}{quote}")),
                    "{text}"
                );
            } else {
                assert!(!text.contains("tcp_udp_affinity"));
            }
            let group = &crate::parser::parse_dae_config(&text).unwrap().groups[0];
            assert_eq!(group.tcp_udp_affinity, value.unwrap_or(true));
            assert_eq!(group.own.tcp_udp_affinity, value.is_some());
        }
    }
}

#[test]
fn source_index_normalizes_upstream_case_and_ignores_duplicate_resolver_responses() {
    let valid = managed_source("dns {\n    upstream { AliDNS: 'udp://223.5.5.5:53' }\n}\n");
    let index = SourceIndex::build(&valid.sources).unwrap();
    assert!(index.upstreams.contains_key("alidns"));
    let dup = "\
dns {
    upstream { AliDNS: 'udp://223.5.5.5:53' }
    resolver {
        R1 {
            upstream: AliDNS
            response { qname(a.example) -> accept }
            response { qname(b.example) -> accept }
        }
        r1 {
            upstream: AliDNS
            response { qname(c.example) -> accept }
        }
    }
}
";
    let mut snap = valid.sources[0].clone();
    snap.content = Arc::from(dup);
    let dup_index = SourceIndex::build(&[snap]).unwrap();
    assert!(dup_index.upstreams.contains_key("alidns"));
    assert_eq!(dup_index.dns_resolver_responses["r1"].rules.len(), 1);
    assert!(
        parse_dae_sources(
            &[(PathBuf::from("main.dae"), Arc::from(dup))],
            SourceLimits::default(),
            &mut Vec::new(),
        )
        .is_err()
    );
}

#[test]
fn group_deletion_removes_the_whole_block_from_its_declaring_source_only() {
    let main = "include { 'child.dae' }\r\ngroup { keep { policy: fallback } }\r\n";
    let child = "# untouched\r\ngroup {\r\n  G {\r\n    policy: fallback # gone\r\n  }\r\n  sibling { policy: fallback }\r\n}\r\n";
    let loaded = parse_dae_sources(
        &[
            (PathBuf::from("main.dae"), Arc::from(main)),
            (PathBuf::from("child.dae"), Arc::from(child)),
        ],
        SourceLimits::default(),
        &mut Vec::new(),
    )
    .unwrap();
    let (index, edited) = remove_group_source(&loaded.sources, "G").unwrap().unwrap();
    assert_eq!(index, 1);
    assert_eq!(
        edited,
        "# untouched\r\ngroup {\r\n  sibling { policy: fallback }\r\n}\r\n"
    );
    let config = crate::parser::parse_dae_config(&edited).unwrap();
    assert_eq!(config.groups.len(), 1);
    assert_eq!(config.groups[0].name, "sibling");
    assert!(
        remove_group_source(&loaded.sources, "missing")
            .unwrap()
            .is_none()
    );
    let repeated = parse_dae_sources(
        &[
            (
                PathBuf::from("main.dae"),
                Arc::from("include { 'child.dae' }\ngroup { G { policy: fallback } }\n"),
            ),
            (PathBuf::from("child.dae"), Arc::from(child)),
        ],
        SourceLimits::default(),
        &mut Vec::new(),
    )
    .unwrap();
    assert!(matches!(
        remove_group_source(&repeated.sources, "G"),
        Err(GroupRemovalError::DeclaredMoreThanOnce(indices)) if indices == [0, 1]
    ));
}
