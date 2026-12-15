use super::*;

const MAIN_DNS: &str = "dns {
 upstream {
  alidns: 'udp://223.5.5.5:53'
  googledns: 'tcp+udp://8.8.8.8:53'
 }
 routing {
  request {
   qname(suffix: example.com) -> AliDNS # domestic
   qname(omitted.example) ->
   qtype(aaaa) -> reject
  }
 }
}
";

const LOCKED_DNS: &str = "dns {
 routing {
  request {
   qname(keyword: internal) -> asis
   fallback: googledns
  }
  response {
   upstream(googledns) && ip(10.0.0.0/8) -> alidns
  }
 }
}
";

/// The source row whose id the rule names, and the text at its line and column.
fn at<'c>(config: &'c Value, rule: &Value) -> (&'c Value, &'c str) {
    let source = &rule["source"];
    let row = config["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == source["source_id"])
        .unwrap();
    let line = row["content"]
        .as_str()
        .unwrap()
        .lines()
        .nth(source["line"].as_u64().unwrap() as usize - 1)
        .unwrap();
    (
        row,
        &line[source["column"].as_u64().unwrap() as usize - 1..],
    )
}

#[tokio::test]
async fn dns_rules_list_both_lists_across_sources_with_spliceable_locations() {
    let fixture = Fixture::new_custom(Access::Metadata, false, |_, files| {
        files.get_mut("main.dae").unwrap().push_str(MAIN_DNS);
        files.insert("locked.dae", LOCKED_DNS.into());
    })
    .await;
    let capabilities = fixture.get("/api/v1/capabilities").await;
    assert_eq!(
        capabilities["resources"]["dns_rules"],
        json!({"available":true,"max_rules":4096})
    );
    let config = fixture.get(CONFIG).await;
    let rules = fixture.get("/api/v1/dns/rules").await;
    let generation = rules["generation_id"].as_str().unwrap();
    assert_eq!(
        rules["request"]
            .as_array()
            .unwrap()
            .iter()
            .map(|rule| (
                rule["rule_id"].as_str().unwrap().strip_prefix(generation),
                rule["index"].as_u64().unwrap(),
                rule["expression"].as_str().unwrap(),
                rule["action"].as_str().unwrap(),
                rule["upstream"].as_str(),
                rule["kind"].as_str().unwrap(),
            ))
            .collect::<Vec<_>>(),
        [
            (
                Some(":dns_request:rule:0"),
                0,
                "qname(suffix: example.com) -> AliDNS",
                "upstream",
                Some("alidns"),
                "rule"
            ),
            (
                Some(":dns_request:rule:1"),
                1,
                "qtype(aaaa) -> reject",
                "reject",
                None,
                "rule"
            ),
            (
                Some(":dns_request:rule:2"),
                2,
                "qname(keyword: internal) -> asis",
                "asis",
                None,
                "rule"
            ),
            (
                Some(":dns_request:fallback"),
                3,
                "fallback: googledns",
                "upstream",
                Some("googledns"),
                "fallback"
            ),
        ]
    );
    for (rule, file, line, column) in [
        (&rules["request"][0], "main.dae", 23, 4),
        (&rules["request"][1], "main.dae", 25, 4),
        (&rules["request"][2], "locked.dae", 4, 4),
        (&rules["request"][3], "locked.dae", 5, 4),
        (&rules["response"][0], "locked.dae", 8, 4),
    ] {
        assert_eq!(rule["source"]["file"], file, "{rule}");
        assert_eq!(rule["source"]["line"], line, "{rule}");
        assert_eq!(rule["source"]["column"], column, "{rule}");
        let (row, text) = at(&config, rule);
        assert_eq!(rule["source"]["content_sha256"], row["content_sha256"]);
        assert_eq!(rule["source"]["span"]["start_column"], column);
        assert_eq!(
            rule["source"]["span"]["end_column"].as_u64().unwrap(),
            column + rule["expression"].as_str().unwrap().len() as u64
        );
        assert_eq!(row["path"], file);
        assert!(
            text.starts_with(rule["expression"].as_str().unwrap()),
            "{text:?} does not start with {rule}"
        );
    }
    assert_eq!(
        rules["response"],
        json!([
            {
                "rule_id": format!("{generation}:dns_response:rule:0"),
                "index": 0,
                "expression": "upstream(googledns) && ip(10.0.0.0/8) -> alidns",
                "action": "requery",
                "upstream": "alidns",
                "source": rules["response"][0]["source"],
                "kind": "rule",
            },
            {
                "rule_id": format!("{generation}:dns_response:fallback"),
                "index": 1,
                "expression": "fallback: accept",
                "action": "accept",
                "upstream": null,
                "source": null,
                "kind": "fallback",
            },
        ])
    );
    assert!(rules["request_fallback_anchor"].is_null());
    assert_eq!(
        rules["response_fallback_anchor"]["source_id"],
        rules["response"][0]["source"]["source_id"]
    );
    assert_eq!(
        rules["response_fallback_anchor"]["insert_at"],
        json!({"start_line":9,"start_column":3,"end_line":9,"end_column":3})
    );
    let encoded = rules.to_string();
    for withheld in [
        SECRET,
        "domestic",
        "omitted",
        fixture.directory.path().to_str().unwrap(),
    ] {
        assert!(!encoded.contains(withheld), "{withheld}");
    }
    fixture.shutdown().await;
}

#[tokio::test]
async fn dns_rules_without_dns_routing_list_only_default_fallbacks() {
    let fixture = Fixture::new(Access::Metadata, false).await;
    let rules = fixture.get("/api/v1/dns/rules").await;
    let generation = rules["generation_id"].as_str().unwrap();
    assert_eq!(
        rules,
        json!({
            "generation_id": generation,
            "request_fallback_anchor": null, "response_fallback_anchor": null,
            "routing": [], "node_host": [], "resolvers": [],
            "request": [{
                "rule_id": format!("{generation}:dns_request:fallback"),
                "index": 0,
                "expression": "fallback: default",
                "action": "upstream",
                "upstream": "default",
                "source": null,
                "kind": "fallback",
            }],
            "response": [{
                "rule_id": format!("{generation}:dns_response:fallback"),
                "index": 0,
                "expression": "fallback: accept",
                "action": "accept",
                "upstream": null,
                "source": null,
                "kind": "fallback",
            }],
        })
    );
    fixture.shutdown().await;
}

#[tokio::test]
async fn dns_stats_exclude_prior_process_events_and_survive_reload() {
    use crate::stats::{DnsStatEvent, record_dns_event};
    const PATH: &str = "/api/v1/x-honk/dns/stats";
    if crate::test_support::run_exact_in_child(
        "HONK_DNS_STATS_CHILD",
        "native_api::config::tests::dns_rules::dns_stats_exclude_prior_process_events_and_survive_reload",
    ) {
        return;
    }
    record_dns_event(DnsStatEvent::CacheHit);
    let fixture = Fixture::new(Access::Admin, false).await;
    let initial = fixture.get(PATH).await;
    let since = &initial["counter_since"];
    let counters = initial["counters"].as_object().unwrap();
    assert_eq!(counters["cache_hit"], "0");
    assert_eq!(counters.len(), 27);
    assert!(!counters.contains_key("singleflight_key_saturation"));
    assert!(!counters.contains_key("singleflight_waiter_saturation"));
    for value in counters.values() {
        let digits = value.as_str().unwrap();
        assert_eq!(digits, digits.parse::<u64>().unwrap().to_string());
    }
    record_dns_event(DnsStatEvent::CacheHit);
    std::fs::write(
        fixture.path("editable.dae"),
        "routing { dip(192.0.2.1) -> block }",
    )
    .unwrap();
    reload(&fixture).await;
    let after = fixture.get(PATH).await;
    assert_eq!(after["counter_since"], *since);
    assert_eq!(after["counters"]["cache_hit"], "1");
    assert!(after["observed_at"].as_str().unwrap() >= since.as_str().unwrap());
    let bad = fixture
        .request(Method::GET, &format!("{PATH}?reset=true"))
        .send()
        .await
        .unwrap();
    error(bad, StatusCode::BAD_REQUEST, "invalid_request").await;
    fixture.shutdown().await;
}

#[tokio::test]
async fn effective_upstreams_use_the_winning_source_and_never_return_uri_credentials() {
    let fixture = Fixture::new_custom(Access::Metadata, false, |_, files| {
        files.get_mut("main.dae").unwrap().push_str("dns { upstream { default: 'udp://192.0.2.1' } }\n");
        files.insert("locked.dae", format!("dns {{ upstream {{ default: 'https://{SECRET}.test:8443/path-token?k=query-token' }} }}\n"));
    }).await;
    let path = "/api/v1/x-honk/dns/upstreams";
    let config = fixture.get(CONFIG).await;
    let current = fixture.get(path).await;
    let rules = fixture.get("/api/v1/dns/rules").await;
    assert_eq!(current["generation_id"], rules["generation_id"]);
    assert_eq!(
        fixture.get("/api").await["links"]["x-honk"]["dns_upstreams"],
        path
    );
    assert_eq!(
        fixture.get("/api/v1/capabilities").await["resources"]["x-honk"]["dns_upstreams"]["available"],
        true
    );
    let rows = current["upstreams"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row["name"], "default");
    assert_eq!(row["scheme"], "https");
    assert_eq!(row["host"], "<redacted>.test");
    assert_eq!(row["port"], 8443);
    assert_eq!(row["path_present"], true);
    let locked = source(&config, &fixture.originals["locked.dae"]);
    assert_eq!(row["source"]["source_id"], locked["id"]);
    assert_eq!(row["source"]["content_sha256"], locked["content_sha256"]);
    for private in [SECRET, "query-token", "path-token", "192.0.2.1"] {
        assert!(!current.to_string().contains(private));
    }
    fixture.shutdown().await;
}

#[tokio::test]
async fn included_pipeline_rules_keep_original_byte_ranges() {
    let source = "dns {\n upstream { local: 'udp://127.0.0.1:53' -> direct }\n resolver {\n checked: local\n -> response {\n rcode(3) -> reject(nodata)\n fallback: accept\n }\n }\n node_host { qname(full: peer.test) -> local }\n routing {\n qtype(a) -> checked\n -> project(off)\n fallback: local\n }\n}\n";
    let fixture = Fixture::new_custom(Access::Metadata, false, |_, files| {
        files.insert("locked.dae", source.into());
    })
    .await;
    let list = fixture.get("/api/v1/dns/rules").await;
    for (row, expected) in [
        (&list["routing"][0], "qtype(a)"),
        (&list["node_host"][0], "qname(full: peer.test)"),
        (&list["resolvers"][0]["response"][0], "rcode(3)"),
    ] {
        let loc = &row["source"];
        assert_eq!(loc["file"], "locked.dae");
        let span = &loc["byte_span"];
        assert!(
            source
                [span["start"].as_u64().unwrap() as usize..span["end"].as_u64().unwrap() as usize]
                .starts_with(expected)
        );
    }
    assert_eq!(
        list["routing"][0]["source"]["segments"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    fixture.shutdown().await;
}
