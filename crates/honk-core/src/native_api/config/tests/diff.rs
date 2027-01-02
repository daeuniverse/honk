use super::*;

async fn validate(fixture: &Fixture, text: &str) -> Value {
    ok(fixture
        .request(Method::POST, VALIDATE)
        .json(&json!({"mode":"full","include_diff":true,"sources":[{"content":text}]}))
        .send()
        .await
        .unwrap())
    .await
}

#[tokio::test]
async fn semantic_diff_preserves_rule_order_multiplicity_and_fallback() {
    const A: &str = "dport(80) -> block";
    const B: &str = "dport(443) -> direct";
    const Q1: &str = "qtype(a) -> reject";
    const Q2: &str = "qtype(aaaa) -> default";
    const R1: &str = "qname(full: example.org) -> reject";
    const R2: &str = "qtype(aaaa) -> accept";
    let fixture=Fixture::new_custom(Access::Admin,false,|_,files|{
        let main=files.get_mut("main.dae").unwrap();
        *main=main.replace(" fallback: direct", &format!(" {A}\n {B}\n fallback: direct"));
        main.push_str(&format!("dns {{ routing {{\n request {{\n {Q1}\n {Q2}\n fallback: default\n }}\n response {{\n {R1}\n {R2}\n fallback: accept\n }}\n}} }}\n"));
    }).await;
    let active = fixture.get(CONFIG).await;
    let base = &fixture.originals["main.dae"];
    let caps = fixture.get("/api/v1/capabilities").await;
    assert_eq!(caps["resources"]["config_validate"]["x-honk"]["diff"], true);
    let noise = base.replace(A, "  dport( 80 ) -> block  # comment only");
    let same = validate(&fixture, &noise).await;
    assert_eq!(same["valid"], true, "{same}");
    assert_eq!(same["diff"]["base_generation_id"], active["generation_id"]);
    assert_eq!(same["diff"]["base_revision"], active["revision"]);
    assert_eq!(same["diff"]["changed"], false, "{same}");
    for (section, first, second, fallback, other) in [
        ("routing", A, B, "fallback: direct", "fallback: block"),
        ("dns_request", Q1, Q2, "fallback: default", "fallback: asis"),
        (
            "dns_response",
            R1,
            R2,
            "fallback: accept",
            "fallback: reject",
        ),
    ] {
        for (text, added, removed, reordered, fb) in [
            (
                base.replace(
                    &format!("{first}\n {second}"),
                    &format!("{second}\n {first}"),
                ),
                0,
                0,
                true,
                false,
            ),
            (
                base.replace(first, &format!("{first}\n {first}")),
                1,
                0,
                false,
                false,
            ),
            (base.replace(first, ""), 0, 1, false, false),
            (base.replace(fallback, other), 0, 0, false, true),
        ] {
            let result = validate(&fixture, &text).await;
            assert_eq!(result["valid"], true, "{result}");
            let diff = &result["diff"];
            let rules = &diff[section];
            assert_eq!(rules["order_changed"], reordered, "{section}: {rules}");
            assert_eq!(rules["fallback_changed"], fb);
            assert_eq!(rules["added_count"], added);
            assert_eq!(rules["removed_count"], removed);
            assert_eq!(rules["changed"], true);
            assert_eq!(diff["changed"], true);
        }
    }
    let invalid = validate(&fixture, "routing {").await;
    assert_eq!(invalid["valid"], false);
    assert_eq!(invalid.get("diff"), Some(&Value::Null));
    assert_eq!(fixture.get(CONFIG).await, active);
    assert_eq!(fixture.reloads.load(Ordering::SeqCst), 0);
    fixture.shutdown().await;
}

#[test]
fn semantic_diff_ignores_generated_and_fetched_state_and_bounds_safe_names() {
    use crate::native_api::{config::diff::compare, secrets::ListenerSecrets};
    use honk_config::{group::Group, node::Node, subscription::Subscription};
    let n =
        Node::from_share_link("trojan://private-node-password@host.example:443#static").unwrap();
    let mut old = Config::default();
    old.nodes.push(n.clone());
    let provider = Subscription {
        name: "feed".into(),
        url: "https://private.test/secret-feed".into(),
        ..Default::default()
    };
    let mut fetched = Node::from_share_link("socks5://192.0.2.1:1080#fetched").unwrap();
    fetched.subscription_id = Some(provider.id);
    old.groups.push(Group {
        name: "pool".into(),
        nodes: vec![n.id, fetched.id],
        filters: vec!["name( 'static' )".into()],
        ..Default::default()
    });
    old.nodes.push(fetched);
    old.subscriptions.push(provider);
    let mut same_tag = old.subscriptions[0].clone();
    same_tag.id = uuid::Uuid::new_v4();
    same_tag.url = "https://another.test/second".into();
    old.subscriptions.push(same_tag);
    let mut new = old.clone();
    new.nodes.pop();
    new.groups[0].nodes.pop();
    new.groups[0].id = uuid::Uuid::new_v4();
    new.groups[0].filters[0] = "name('static')".into();
    new.subscriptions[0].id = uuid::Uuid::new_v4();
    new.subscriptions[0].node_count = 77;
    let mask = ListenerSecrets::empty().with_secret("active-listener");
    let compare = |new: &Config| compare(&old, new, &mask, &[], "instance:3", None);
    let same = compare(&new);
    assert_eq!(same["base_revision"], Value::Null);
    assert_eq!(same["changed"], false, "{same}");
    new.experimental.native_api.secret = "candidate-listener".into();
    new.nodes[0].mark = Some(3);
    new.groups[0].check_interval = Some(20);
    new.subscriptions[0].url = "https://changed.test/never-print".into();
    for name in [
        "n-private-node-password",
        "n-active-listener",
        "n-candidate-listener",
        "https://private.test/spec",
        &"长".repeat(100),
    ] {
        let mut extra = n.clone();
        extra.name = name.into();
        new.nodes.push(extra);
    }
    let mut shadow = new.dns.upstream[0].clone();
    shadow.address = "ignored.invalid".into();
    new.dns.upstream.insert(0, shadow);
    let diff = compare(&new);
    assert_eq!(diff["nodes"]["changed_count"], 1);
    assert_eq!(diff["nodes"]["added_count"], 5);
    assert_eq!(diff["groups"]["changed_count"], 1);
    assert_eq!(diff["providers"]["added_count"], 0);
    assert_eq!(diff["providers"]["removed_count"], 0);
    assert_eq!(diff["providers"]["changed_count"], 1);
    assert_eq!(diff["dns_upstreams"]["changed_count"], 0);
    let text = diff.to_string();
    for hidden in [
        "private-node-password",
        "active-listener",
        "candidate-listener",
        "https://",
        "ignored.invalid",
        "never-print",
    ] {
        assert!(!text.contains(hidden));
    }
    for i in 0..70 {
        new.subscriptions.push(Subscription {
            name: format!("provider-{i}"),
            ..Default::default()
        });
    }
    new.dns.upstream.last_mut().unwrap().address = "192.0.2.2:53".into();
    let diff = compare(&new);
    assert_eq!(diff["providers"]["added_count"], 70);
    assert_eq!(diff["providers"]["items"].as_array().unwrap().len(), 64);
    assert_eq!(diff["providers"]["truncated"], true);
    assert_eq!(diff["truncated"], true);
    assert_eq!(diff["dns_upstreams"]["changed_count"], 1);
}

#[test]
fn semantic_diff_detects_tls_verification_and_wireguard_tuning() {
    use crate::native_api::{config::diff::compare, secrets::ListenerSecrets};
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use honk_config::node::Node;
    let wg = format!(
        "wg://{}@peer.test:51820?publickey={}&address=10.0.0.2",
        URL_SAFE_NO_PAD.encode([1; 32]),
        URL_SAFE_NO_PAD.encode([2; 32])
    );
    for (link, option) in [
        ("trojan://password@host.test#edge", "tls"),
        (&wg, "mtu"),
        (&wg, "keepalive"),
    ] {
        let base = Config {
            nodes: vec![Node::from_share_link(link).unwrap()],
            ..Default::default()
        };
        let mut candidate = base.clone();
        let node = &mut candidate.nodes[0];
        match option {
            "tls" => node.tls_mut().unwrap().skip_cert_verify = true,
            "mtu" => node.wireguard_mut().unwrap().mtu = 1380,
            _ => node.wireguard_mut().unwrap().persistent_keepalive = Some(25),
        }
        assert_eq!(node.derive_id(), base.nodes[0].derive_id());
        let diff = compare(
            &base,
            &candidate,
            &ListenerSecrets::empty(),
            &[],
            "instance:1",
            None,
        );
        assert_eq!(diff["nodes"]["changed_count"], 1, "{option}");
        assert_eq!(diff["changed"], true);
    }
}

#[test]
fn semantic_diff_uses_parser_filter_predicates_without_members() {
    use crate::native_api::{config::diff::compare, secrets::ListenerSecrets};
    for (left, right, changed) in [
        ("name(foo: bar)", "name(foo:bar)", true),
        ("name( 'static' )", "name('static')", false),
        ("name(keyword: foo)", "name(keyword:foo)", false),
        ("!subtag(x)", "subtag(x)", true),
    ] {
        let mut base = Config::default();
        base.groups.push(honk_config::group::Group {
            name: "pool".into(),
            filters: vec![left.into()],
            ..Default::default()
        });
        let mut candidate = base.clone();
        candidate.groups[0].filters[0] = right.into();
        let diff = compare(
            &base,
            &candidate,
            &ListenerSecrets::empty(),
            &[],
            "instance:1",
            None,
        );
        assert_eq!(
            diff["groups"]["changed_count"],
            usize::from(changed),
            "{left} vs {right}"
        );
        assert_eq!(diff["changed"], changed);
    }
}

#[test]
fn removed_rules_report_exact_count_and_smallest_visible_positions() {
    use crate::native_api::{config::diff::compare, secrets::ListenerSecrets};
    let parse = |net: &str, n| {
        let mut text = "routing {\n".to_owned();
        for port in 1..=n {
            use std::fmt::Write;
            writeln!(text, "{net}({port}) -> block").unwrap();
        }
        text.push_str("fallback: direct\n}\n");
        honk_config::parser::parse_dae_config(&text).unwrap()
    };
    let base = parse("dport", 80);
    for added in [0, 63, 64, 65] {
        let diff = compare(
            &base,
            &parse("sport", added),
            &ListenerSecrets::empty(),
            &[],
            "instance:1",
            None,
        );
        let r = &diff["routing"];
        assert_eq!(r["added_count"], added);
        assert_eq!(r["removed_count"], 80);
        let items = r["items"].as_array().unwrap();
        assert_eq!(items.len(), 64);
        assert_eq!(r["truncated"], true);
        for (index, item) in items.iter().skip(added).enumerate() {
            assert_eq!(item["kind"], "removed");
            assert_eq!(item["before"], index);
        }
    }
}

#[test]
fn validate_diff_detects_tcp_udp_affinity_and_dns_fields() {
    use crate::native_api::{config::diff::compare, secrets::ListenerSecrets};
    use honk_config::{
        dns::{
            DnsStrategy,
            pipeline::{Resolvers, RuleTable},
        },
        group::Group,
    };

    let mut base = Config::default();
    base.groups.push(Group {
        name: "pool".into(),
        ..Default::default()
    });
    let diff = |candidate: &Config| {
        compare(
            &base,
            candidate,
            &ListenerSecrets::empty(),
            &[],
            "instance:1",
            None,
        )
    };
    assert_eq!(diff(&base)["changed"], false);
    assert_eq!(diff(&base)["dns"]["changed"], false);
    assert_eq!(diff(&base)["experimental"]["changed"], false);

    // Group tcp_udp_affinity change
    let mut affinity = base.clone();
    affinity.groups[0].tcp_udp_affinity = !base.groups[0].tcp_udp_affinity;
    let out = diff(&affinity);
    assert_eq!(out["changed"], true);
    assert_eq!(out["groups"]["changed_count"], 1);

    // Every Tier 1/2 DnsConfig field
    type Mutator = fn(&mut Config);
    let dns_cases: &[(&str, Mutator)] = &[
        ("client_subnet", |c| {
            c.dns.client_subnet = "198.51.100.0/24".into();
        }),
        ("strategy", |c| c.dns.strategy = DnsStrategy::PreferIpv6),
        ("bind", |c| c.dns.bind = "127.0.0.1:5353".into()),
        ("hosts", |c| c.dns.hosts.push("/etc/hosts".into())),
        ("cache", |c| c.dns.cache.max_size += 1),
        ("fixed_domain_ttl", |c| {
            c.dns.fixed_domain_ttl.insert("example.test".into(), 60);
        }),
        ("resolver", |c| c.dns.resolver = Some(Resolvers::default())),
        ("node_host", |c| {
            c.dns.node_host = Some(RuleTable::default());
        }),
        ("routing.flat", |c| {
            c.dns.routing.flat = Some(RuleTable::default());
        }),
    ];
    for &(label, mutate) in dns_cases {
        let mut candidate = base.clone();
        mutate(&mut candidate);
        let out = diff(&candidate);
        assert_eq!(out["dns"]["changed"], true, "{label}: {out}");
        assert_eq!(out["changed"], true, "{label}: {out}");
    }

    // Experimental section change
    let mut experimental = base.clone();
    experimental.experimental.native_api.record_flows =
        !experimental.experimental.native_api.record_flows;
    let out = diff(&experimental);
    assert_eq!(out["experimental"]["changed"], true);
    assert_eq!(out["changed"], true);
}

#[test]
fn project_diagnostic_emits_static_field_and_omits_non_static() {
    use honk_config::diagnostic::{DetailedDiagnostic, DiagnosticSources, SafeValue, SettingPath};

    let src = DiagnosticSources::new(None).root();
    let static_diag = DetailedDiagnostic::warning(
        "restart-required",
        src.clone(),
        SettingPath::new("global").field("tproxy_port"),
        SafeValue::Empty,
        "restart required",
    );
    let projected =
        crate::native_api::config::project_diagnostic(&static_diag, &[], &HashMap::new(), None);
    assert_eq!(projected["field"], "global.tproxy_port");

    let indexed_diag = DetailedDiagnostic::warning(
        "invalid-config-value",
        src,
        SettingPath::new("groups").index(0).field("policy"),
        SafeValue::Empty,
        "bad policy",
    );
    let projected =
        crate::native_api::config::project_diagnostic(&indexed_diag, &[], &HashMap::new(), None);
    assert!(projected.get("field").is_none(), "{projected}");
}

#[test]
fn ech_upstream_only_changes_live_dns_not_restart_requirements() {
    let before = honk_config::parser::parse_dae_config(
        "dns {\n upstream { default: 'tls://192.0.2.1' -> direct }\n}",
    )
    .unwrap();
    let mut after = before.clone();
    after.dns.ech_upstream = Some("default".into());
    after.validate_detailed().unwrap();
    let diff = crate::native_api::config::diff::compare(
        &before,
        &after,
        &crate::native_api::secrets::ListenerSecrets::empty(),
        &[],
        "instance:1",
        None,
    );
    assert_eq!(diff["dns"]["changed"], true);
    assert_eq!(diff["changed"], true);
    assert_eq!(diff["dns_upstreams"]["changed_count"], 0);
    let files = crate::control::LogFiles {
        effective: crate::resolved_log_file_path(&before, None),
        cli_override: None,
    };
    assert!(
        crate::control::reload::restart_required_fields(
            &before,
            &after,
            &files,
            &Default::default()
        )
        .is_empty()
    );
}
