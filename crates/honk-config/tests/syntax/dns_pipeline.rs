use honk_config::{
    Config,
    diagnostic::DetailedDiagnostic,
    dns::{DnsConfig, DnsResponseAction, pipeline::*},
    parser::{self, parse_dae_config_with_detailed_diagnostics as parse},
};
use serde_json::json;

fn dns(body: &str) -> DnsConfig {
    parse(&format!("dns {{\n{body}\n}}"), &mut Vec::new())
        .unwrap()
        .dns
}

fn refused(body: &str) -> String {
    parse(&format!("dns {{\n{body}\n}}"), &mut Vec::new())
        .expect_err("invalid DNS policy was accepted")
        .diagnostic
        .code
        .to_owned()
}

#[test]
fn two_pass_fold_and_blank_line() {
    let sources = |arrow: &str, gap: &str| {
        format!(
            "dns {{\nresolver {{\n checked: ecs(auto(9.9.9.9))\n{gap}  {arrow} default\n  {arrow} response {{\n    cname(full: 'a -> b') -> reject(nodata)\n    fallback: accept\n  }}\n}}\n}}"
        )
    };
    let a = parse(&sources("->", "# first\n  # second\n"), &mut Vec::new()).unwrap();
    let b = parse(&sources("|>", ""), &mut Vec::new()).unwrap();
    assert_eq!(a.dns, b.dns);
    let (_, chain) = &a.dns.resolver.unwrap().0[0];
    assert!(
        matches!(&chain[..],[StageExpr::Ecs(_),StageExpr::Forward(n),StageExpr::Response(r)] if n=="default" && r.rules.len()==1)
    );
    let bad = sources("|>", "# comment\n \n# comment\n");
    let e = parse(&bad, &mut Vec::new()).expect_err("blank line must break the DNS continuation");
    assert_eq!(e.diagnostic.code, "invalid-dns-pipeline");
    assert_eq!(e.diagnostic.line, Some(7));
    assert!(bad[e.diagnostic.span.unwrap()].starts_with("|>"));
    let a = dns("resolver { x: default -> response {} }");
    let b = dns("resolver { x: default\n |> response {} }");
    assert_eq!(a, b);
    assert!(
        matches!(a.resolver.unwrap().0[0].1.last(),Some(StageExpr::Response(t)) if t.rules.is_empty())
    );
}

#[test]
fn rule_target_continuations_preserve_the_condition_and_block() {
    let inline = dns("routing { qname(a) -> default -> response { has_resp -> accept } }");
    let folded = dns("routing { qname(a)\n  -> default\n  -> response { has_resp -> accept } }");
    assert_eq!(folded.routing.flat, inline.routing.flat);
    for body in [
        "routing { qname(a) |> default\n -> default }",
        "routing { qname(a) { garbage }\n -> default }",
        "resolver { r { upstream: default\n -> ttl(30) } }",
        "routing { fallback:\n -> default }",
    ] {
        assert_eq!(refused(body), "invalid-dns-pipeline", "{body}");
    }
    assert_eq!(
        refused("upstream { ali: 'udp://192.0.2.53' }\nrouting { qname(a) -> ali }"),
        "missing-dns-fallback"
    );
}

#[test]
fn physical_boundaries_and_quoted_connectors() {
    for body in [
        "resolver { -> default }",
        "resolver { x: default -> }",
        "resolver { x: default |>}",
        "resolver { x: default ->'cn' }",
        "resolver { x: default\n ->'cn' }",
        "resolver { empty {} }",
        "resolver { x: default }\nresolver { |> ttl(60) }",
        "upstream { default: 'udp://127.0.0.1' |> direct }",
        "upstream { default: 'udp://127.0.0.1' ->'direct' }",
        "routing { qname(example) |> default }",
        "cache { named {} }",
        "node_host: default",
        "resolver { x {\n upstream: default\n surprise: 3\n} }",
        "resolver { x: ecs(auto(9.9.9.9) -> default }",
    ] {
        assert!(
            parse(&format!("dns {{\n{body}\n}}"), &mut Vec::new()).is_err(),
            "{body}"
        );
    }
    for input in [
        "resolver { x: default\n |> 'unterminated\n}",
        "resolver {\n x 'unterminated\n { upstream: default }\n}",
        "cache { size: 'unterminated\n}",
    ] {
        let raw = format!("dns {{\n{input}\n}}");
        let e = parse(&raw, &mut Vec::new()).unwrap_err();
        assert_eq!(e.diagnostic.code, "unterminated-quote", "{input}");
        assert_eq!(e.diagnostic.span.unwrap().start, raw.find('\'').unwrap());
    }
    let cfg = parse(
        "global { unknown |> key {} log_level: debug }",
        &mut Vec::new(),
    )
    .unwrap();
    assert_eq!(cfg.global.log_level, "debug");
    let d = dns("upstream { default: 'https://dns.example/q?q=|>' outbound: direct }");
    assert!(d.upstream[0].address.ends_with("?q=|>"));
    assert_eq!(d.upstream[0].outbound.as_deref(), Some("direct"));
}

#[test]
fn resolver_forms_and_effective_path_policy() {
    let form_a = "resolver { inner {\n cache: false\n drop_qtype: https, a\n ecs: auto(9.9.9.9)\n upstream: default\n timeout: 2s\n response { fallback: accept }\n ttl: 60..300\n prefer: ipv4\n project: off\n} }";
    let form_b = "resolver { inner: cache(off) |> drop_qtype(https, a) -> ecs(auto(9.9.9.9)) -> forward(DEFAULT, timeout: 2s)\n -> response { fallback: accept }\n |> ttl(min: 60, max: 300) -> prefer(ipv4) -> project(false) }";
    let wrapper = "resolver { outer: inner -> ecs(strip) -> drop_qtype(aaaa, a) -> ttl(100) -> prefer(none) -> timeout(3s)\n -> response { fallback: reject } }";
    let cfg = dns(&format!("{form_a}\n{wrapper}"));
    assert_eq!(cfg, dns(&format!("{form_b}\n{wrapper}")));
    let r = cfg.resolver.as_ref().unwrap();
    let p = PathPolicy::from_leaf(r.0.iter().map(|(_, v)| v.as_slice()), Some(2500));
    assert!(p.cache_off);
    assert_eq!(p.drop_qtype, [1, 28, 65]);
    assert_eq!(p.ecs, Some(Ecs::Auto("9.9.9.9".parse().unwrap())));
    assert_eq!(p.timeout_ms, Some(2000));
    assert_eq!(p.project, Some(false));
    assert_eq!(p.prefer, Some(Prefer::Off));
    assert_eq!(p.effective_ttl(123, Some(80), 50), 100);
    assert_eq!(p.responses[0].fallback, Some(vec![StageExpr::Accept]));
    assert_eq!(
        p.responses[1].fallback,
        Some(vec![StageExpr::Reject(Reject::Nodata)])
    );
    let p = PathPolicy::from_leaf([], Some(100));
    assert_eq!(
        (
            p.project,
            p.prefer,
            p.effective_ttl(123, Some(80), 50),
            p.effective_ttl(123, None, 50),
            p.effective_ttl(123, None, 0)
        ),
        (None, None, 80, 50, 123)
    );
    for arg in [
        "ttl(0)",
        "ttl(60..50)",
        "ttl(..)",
        "ttl(min: 0)",
        "cache(on)",
        "forward(default, timeout: 10ms)",
        "timeout(2s)",
    ] {
        refused(&format!(
            "resolver {{ x: forward(default, timeout: 1s) -> {arg} }}"
        ));
    }
}

#[test]
fn compatibility_cache_and_direct_safe_namespaces() {
    let classic =
        dns("upstream { DEFAULT: 'udp://127.0.0.1' }\nrouting { response { fallback: reject } }");
    assert_eq!(
        (
            classic.cache.ttl,
            classic.cache.max_size,
            classic.cache.stale_reply_ttl,
            classic.cache.enabled
        ),
        (600, 10000, 30, true)
    );
    assert_eq!(classic.routing.response.fallback, DnsResponseAction::Reject);
    assert!(classic.pipeline_field().is_none());
    let new = dns("cache {}");
    assert_eq!(
        (new.cache.ttl, new.cache.max_size, new.cache.stale_reply_ttl),
        (0, 10000, 30)
    );
    assert_eq!(
        new.cache.policy,
        Some(CachePolicy {
            neg_ttl: 300,
            stale_retention: 3600,
            persist: true
        })
    );
    assert_eq!(dns("cache {\n size: 23\n ttl: 123\n neg_ttl: 11\n stale_ttl: 9\n stale_retention: 17\n persist: false\n}").cache.policy,Some(CachePolicy {neg_ttl:11,stale_retention:17,persist:false}));
    let t1 = dns(
        "upstream { ALI: 'udp://127.0.0.1' -> direct }\nresolver { ChEcKeD: ALI }\nrouting { request { fallback: CHECKED } }",
    );
    assert_eq!(t1.cache.ttl, 600);
    assert_eq!(
        t1.resolver.unwrap().0[0],
        ("checked".into(), vec![StageExpr::Forward("ali".into())])
    );
    for name in [
        "Default",
        "AsIs",
        "hosts",
        "reject",
        "reply",
        "accept",
        "direct",
        "fallback",
        "parallel",
        "forward",
        "cache",
        "prefer",
        "project",
        "ttl",
        "ecs",
        "drop_qtype",
        "response",
    ] {
        assert_eq!(
            refused(&format!("resolver {{ {name}: DEFAULT }}")),
            "dns-name-conflict"
        );
    }
    for stage in [
        "cache(off)",
        "project(on)",
        "prefer(off)",
        "ttl(1)",
        "drop_qtype(a)",
        "response {}",
    ] {
        let src = format!(
            "upstream {{ default: 'udp://127.0.0.1' -> direct }}\nresolver {{ x: default -> {stage} }}\nnode_host {{ fallback: x }}"
        );
        assert_eq!(refused(&src), "dns-direct-safe", "{stage}");
    }
    for target in ["asis", "reject(nxdomain)", "reply(::1)", "hosts"] {
        assert_eq!(
            refused(&format!("node_host {{ fallback: {target} }}")),
            "dns-direct-safe"
        );
    }
    for leaf in ["", " -> proxy"] {
        assert_eq!(
            refused(&format!(
                "upstream {{ default: 'udp://127.0.0.1'{leaf} }}\nresolver {{ alias: default }}\nnode_host {{ fallback: alias }}"
            )),
            "dns-direct-safe"
        );
    }
}

#[test]
fn post_merge_and_direct_safe() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root.dae");
    let include = dir.path().join("child.dae");
    for (a, b, code) in [
        ("cache {}", "max_cache_size: 10000", "mixed-dns-cache"),
        (
            "routing { request {} }",
            "routing { fallback: default }",
            "mixed-dns-routing",
        ),
        (
            "node_host {}",
            "routing { request { subtag(tag) -> default } }",
            "mixed-dns-node-host",
        ),
        (
            "resolver { cn: default }",
            "upstream { CN: 'udp://127.0.0.1' }",
            "dns-name-conflict",
        ),
        (
            "resolver { cn: default }",
            "resolver { CN: asis }",
            "dns-name-conflict",
        ),
        (
            "upstream { local: 'udp://127.0.0.1' -> proxy }",
            "upstream { LOCAL: 'udp://127.0.0.2' -> direct }\nresolver { x: local }\nnode_host { fallback: x }",
            "dns-direct-safe",
        ),
        (
            "upstream { default: 'udp://127.0.0.1' }",
            "upstream { default: 'udp://127.0.0.2' }\ncache {}",
            "dns-name-conflict",
        ),
        (
            "resolver { x: default }",
            "resolver { |> ttl(31) }",
            "invalid-dns-pipeline",
        ),
    ] {
        for (a, b) in [(a, b), (b, a)] {
            std::fs::write(&include, format!("dns {{\n{a}\n}}")).unwrap();
            std::fs::write(&root, format!("include {{ child.dae }}\ndns {{\n{b}\n}}")).unwrap();
            let error = Config::from_file_with_detailed_diagnostics(
                root.to_str().unwrap(),
                &mut Vec::new(),
            )
            .expect_err("merged DNS declarations must be rejected");
            assert_eq!(error.diagnostic.code, code, "{a} / {b}");
            assert!(error.diagnostic.span.is_some() && error.diagnostic.line.is_some());
        }
    }
}

#[test]
fn tier0_case_folding_collision() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root.dae");
    let child = dir.path().join("child.dae");
    let entry = |name: &str, port| format!(" {name}: 'udp://127.0.0.1:{port}'\n");
    for (split, repeat) in [(false, false), (false, true), (true, false)] {
        for (a, b) in [("main", "MAIN"), ("MAIN", "main")] {
            let first = entry(a, 5301);
            let last = entry(b, 5302);
            let (root_text, child_text) = if split {
                (
                    format!("include {{ child.dae }}\ndns {{ upstream {{\n{first}}} }}\n"),
                    format!("dns {{ upstream {{\n{last}}} }}\n"),
                )
            } else {
                let extra = if repeat { &first[..] } else { "" };
                (
                    format!("dns {{ upstream {{\n{first}{extra}{last}}} }}\n"),
                    String::new(),
                )
            };
            std::fs::write(&root, &root_text).unwrap();
            std::fs::write(&child, &child_text).unwrap();
            let mut rows = Vec::new();
            let error =
                Config::from_file_with_detailed_diagnostics(root.to_str().unwrap(), &mut rows)
                    .expect_err("folded upstream declarations must not override one another");
            let later = &error.diagnostic;
            let mut notes = rows
                .iter()
                .filter(|d| d.code == "dns-name-first-declaration");
            let earlier = notes.next().expect("missing first declaration");
            assert!(notes.next().is_none() && !earlier.terminal && later.terminal);
            assert_eq!(later.code, "dns-name-conflict");
            assert_eq!(later.related_indices, [1]);
            assert!(earlier.source.same_table(&later.source));
            assert_eq!(earlier.source.index(), 0);
            assert_eq!(later.source.index(), usize::from(split));
            assert_eq!(earlier.entry_index, Some(1));
            assert_eq!(later.entry_index, Some(2 + usize::from(repeat)));
            assert_eq!(earlier.line, Some(if split { 3 } else { 2 }));
            assert_eq!(
                later.line,
                Some(if split { 2 } else { 3 + usize::from(repeat) })
            );
            assert_eq!(&root_text[earlier.span.clone().unwrap()], a);
            let last_file = if split { &child_text } else { &root_text };
            assert_eq!(&last_file[later.span.clone().unwrap()], b);
            let paths = later.source.sources().metadata();
            assert_eq!(paths[0].path.as_ref(), Some(&root));
            assert_eq!(
                paths[later.source.index()].path.as_ref(),
                Some(if split { &child } else { &root })
            );
        }
    }
    assert_eq!(
        refused(
            "upstream { main: 'udp://127.0.0.1' -> proxy\n MAIN: 'udp://127.0.0.2' -> direct }\nrouting { request { subtag(tag) -> main } }"
        ),
        "subtag-dns-upstream-route"
    );
    let same = dns(
        "upstream { MAIN: 'udp://127.0.0.1:5301'\n MAIN: 'udp://127.0.0.1:5302' }\nrouting { request { fallback: main } }",
    );
    assert_eq!(
        same.upstream
            .iter()
            .map(|u| (u.name.as_str(), u.address.as_str()))
            .collect::<Vec<_>>(),
        [("main", "127.0.0.1:5301"), ("main", "127.0.0.1:5302")]
    );
}

#[test]
fn structured_upstream_case_collisions_have_one_terminal_code() {
    let dir = tempfile::tempdir().unwrap();
    let value = json!({"dns":{"upstream":[{"name":"main","address":"127.0.0.1:5301"},{"name":"MAIN","address":"127.0.0.1:5302"}]}});
    for (ext, text) in [
        ("json", serde_json::to_string(&value).unwrap()),
        ("yaml", serde_yaml::to_string(&value).unwrap()),
        ("toml", toml::to_string(&value).unwrap()),
    ] {
        let file = dir.path().join(format!("entry.{ext}"));
        std::fs::write(&file, &text).unwrap();
        let mut rows = Vec::new();
        let err = Config::from_file_with_detailed_diagnostics(file.to_str().unwrap(), &mut rows)
            .unwrap_err();
        assert_eq!(err.diagnostic.code, "dns-name-conflict", "{ext}");
        assert_eq!(err.diagnostic.entry_index, Some(2));
        assert_eq!(err.diagnostic.related_indices, [1]);
        assert_eq!(rows.iter().filter(|d| d.terminal).count(), 1);
        let message = match ext {
            "json" => serde_json::from_str::<Config>(&text)
                .unwrap_err()
                .to_string(),
            "yaml" => serde_yaml::from_str::<Config>(&text)
                .unwrap_err()
                .to_string(),
            _ => toml::from_str::<Config>(&text).unwrap_err().to_string(),
        };
        assert!(message.contains("dns-name-conflict"), "{ext}: {message}");
    }
    assert!(
        serde_json::from_value::<DnsConfig>(value["dns"].clone())
            .unwrap_err()
            .to_string()
            .contains("dns-name-conflict")
    );
    let leaf: honk_config::dns::DnsUpstream =
        serde_json::from_value(value["dns"]["upstream"][1].clone()).unwrap();
    assert_eq!(leaf.name, "main");
}

#[test]
fn graph_limits_and_contexts() {
    let chain = |n| {
        (0..n)
            .map(|i| {
                format!(
                    " r{i}: {}",
                    if i + 1 == n {
                        "default".into()
                    } else {
                        format!("r{}", i + 1)
                    }
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    assert_eq!(
        dns(&format!("resolver {{\n{}\n}}", chain(8)))
            .resolver
            .unwrap()
            .0
            .len(),
        8
    );
    assert_eq!(
        refused(&format!("resolver {{\n{}\n}}", chain(9))),
        "dns-resolver-depth"
    );
    for (s, code) in [
        ("resolver { x: y\n y: x }", "dns-resolver-cycle"),
        (
            "resolver { x: default -> response { fallback: x } }",
            "dns-resolver-cycle",
        ),
        (
            "resolver { x: parallel(default, y)\n y: z\n z: parallel(default,default) }",
            "nested-dns-parallel",
        ),
        (
            "resolver { x: parallel(default, default, fallback(default,default,default)) }",
            "dns-branch-width",
        ),
        (
            "resolver { x: fallback(default, y)\n y: z\n z: default -> cache(off) }",
            "dns-branch-cache",
        ),
        ("routing { fallback: missing }", "unknown-dns-target"),
        ("routing { misspelled: default }", "invalid-dns-pipeline"),
        ("routing { subtag(tag) -> default }", "dns-subtag-context"),
        (
            "resolver { x: default -> response { upstream(x) -> accept } }",
            "invalid-dns-predicate",
        ),
        (
            "resolver { x: parallel(default,default,accept: ingress(bind)) }",
            "invalid-dns-predicate",
        ),
        (
            "resolver { x: default -> response { sip(::1) -> accept } }",
            "invalid-dns-predicate",
        ),
        (
            "resolver { x {\n upstream: default\n reply: ::1\n } }",
            "duplicate-dns-stage",
        ),
    ] {
        assert_eq!(refused(s), code, "{s}");
    }
    for p in [
        "has_resp",
        "has_wanted_ans",
        "rcode(nxdomain)",
        "resp_ip(geoip:cn)",
        "cname(example)",
        "upstream(default)",
    ] {
        assert_eq!(
            refused(&format!("routing {{ {p} -> default }}")),
            "invalid-dns-predicate",
            "{p}"
        );
    }
    let d = dns(
        "routing { sip(2001:db8::/32) && ingress(bind, api) && qclass(IN) -> reply(127.0.0.1, ::1, ttl: 60)\n fallback: hosts }",
    );
    let r = &d.routing.flat.unwrap().rules[0];
    assert!(
        matches!(&r.conditions[0].predicate, Predicate::Sip(n) if n[0].to_string()=="2001:db8::/32")
    );
    assert!(
        matches!(&r.target[0], StageExpr::Reply{addresses,ttl:Some(ttl)} if addresses.len()==2 && addresses[1].is_ipv6() && ttl.get()==60)
    );
}

#[test]
fn warnings_and_geo_cover_branch_accepts() {
    let mut notices = Vec::<DetailedDiagnostic>::new();
    let src = "dns {\n upstream {\n default: 'tls://dns.example:853' -> direct\n }\n resolver {\n local: ecs(strip) -> default -> ttl(31) -> prefer(ipv4)\n wrapper: local -> ttl(99) -> drop_qtype(a) -> ecs(auto)\n race: parallel(wrapper, default, wait: 10ms, accept: has_wanted_ans && resp_ip(geoip: only-in-accept))\n  -> response { cname(geosite: res) -> accept }\n }\n routing { qname(geosite: flat) -> race }\n node_host { subtag(tag) && qname(geosite: host) -> default }\n}";
    let cfg = parse(src, &mut notices).unwrap();
    for code in [
        "short-dns-secondary-wait",
        "shadowed-ecs-policy",
        "shadowed-ttl-policy",
        "drop-preferred-qtype",
        "node-host-needs-bootstrap",
    ] {
        let d = notices
            .iter()
            .find(|d| d.code == code)
            .unwrap_or_else(|| panic!("missing {code}"));
        assert!(d.line.is_some() && d.span.as_ref().is_some_and(|s| !src[s.clone()].is_empty()));
    }
    let (mut site, mut ip) = (Vec::new(), Vec::new());
    cfg.dns
        .visit_pipeline_geo(|s| site.push(s.to_owned()), |s| ip.push(s.to_owned()));
    site.sort();
    assert_eq!(site, ["flat", "host", "res"]);
    assert_eq!(ip, ["only-in-accept"]);
}

#[test]
fn source_index_retains_folded_physical_ranges() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root.dae");
    let child = dir.path().join("child.dae");
    std::fs::write(
        &root,
        "include { child.dae }\ndns { node_host { fallback: default } }",
    )
    .unwrap();
    let input = "dns {\nupstream { default: 'udp://127.0.0.1' -> direct }\nresolver { Foo: default\n -> response { upstream(DEFAULT) -> default -> response { has_resp -> reject }\n fallback: accept } }\nrouting { qname(x) -> foo\n# comment\n |> ttl(90)\n fallback: default }\n}";
    std::fs::write(&child, input).unwrap();
    let loaded = parser::load_dae_sources(
        &root,
        &Default::default(),
        Default::default(),
        &mut Vec::new(),
    )
    .unwrap();
    let idx = parser::source_edit::SourceIndex::build(&loaded.sources).unwrap();
    let r = &idx.dns_routing.rules[0];
    assert_eq!(
        r.segments
            .iter()
            .map(|s| &input[s.clone()])
            .collect::<Vec<_>>(),
        ["qname(x) -> foo", "|> ttl(90)"]
    );
    assert_eq!(
        &input[r.byte_span.clone()],
        "qname(x) -> foo\n# comment\n |> ttl(90)"
    );
    assert_eq!(loaded.sources[r.location.source_index].path, child);
    assert_eq!(
        idx.dns_routing.fallback.unwrap().location.span.start_line,
        9
    );
    assert_eq!(
        idx.dns_node_host.fallback.unwrap().location.source_index,
        0
    );
    let response = &idx.dns_resolver_responses["foo"];
    assert_eq!(response.rules.len(), 1);
    assert_eq!(
        &input[response.rules[0].byte_span.clone()],
        "upstream(DEFAULT) -> default -> response { has_resp -> reject }"
    );
    assert_eq!(
        response.fallback.as_ref().unwrap().expression,
        "fallback: accept"
    );
}

#[test]
fn structured_dns_shares_static_validation() {
    let cfg = dns(
        "cache {}\nresolver { Root: parallel(DEFAULT,default,accept: upstream(DEFAULT)) }\nrouting { fallback: root }",
    );
    let wire = json!({"dns":cfg});
    #[derive(serde::Serialize)]
    struct Document<'a> {
        dns: &'a DnsConfig,
    }
    for restored in [
        serde_json::from_value::<Config>(wire.clone()).unwrap(),
        serde_yaml::from_str(&serde_yaml::to_string(&wire).unwrap()).unwrap(),
        toml::from_str(&toml::to_string(&Document { dns: &cfg }).unwrap()).unwrap(),
    ] {
        assert_eq!(restored.dns, cfg);
    }
    let legacy: Config = serde_json::from_value(json!({"dns":{
        "resolver":{"Named":[{"forward":"default"}]},
        "routing":{"rules":[{"domain":"example","upstream":"NAMED"}],"fallback":"NAMED"}
    }}))
    .unwrap();
    assert_eq!(
        legacy.dns.routing.effective_request().fallback,
        honk_config::dns::DnsRequestAction::Upstream("named".into())
    );
    for bad in [
        json!({"resolver":{"r":[{"forward":"R"}]}}),
        json!({"resolver":{"Default":[{"forward":"default"}]}}),
        json!({"resolver":{"bad name":[{"forward":"default"}]}}),
        json!({"resolver":{"R":[{"forward":"default"}],"r":[{"forward":"default"}]}}),
        json!({"node_host":{"fallback":[{"forward":"default"}]}}),
        json!({"routing":{"request":null,"flat":{"rules":[]}}}),
        json!({"cache":{"size":10,"enabled":false}}),
        json!({"cache":{},"optimistic_cache_ttl":600}),
        json!({"cache":{"unknown":false}}),
    ] {
        assert!(
            serde_json::from_value::<Config>(json!({"dns":bad})).is_err(),
            "{bad}"
        );
    }
}
