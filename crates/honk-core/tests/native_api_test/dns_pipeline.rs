use super::*;
use honk_dns::{query::QueryContext, response::make_address_response};

async fn post(client: &contract::ContractClient, url: &str, body: Value) -> Response {
    client
        .post(url)
        .bearer_auth(SECRET)
        .json(&body)
        .send()
        .await
        .unwrap()
}

#[tokio::test]
async fn targets_are_exclusive_and_resolver_names_are_not_upstreams() {
    let hosts = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(hosts.path(), "full:owned.test 192.0.2.31\n").unwrap();
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let source = format!(
        "dns {{\n use_host: '{}'\n upstream {{ default: 'udp://{}' -> direct }}\n resolver {{ local: default -> ttl(90) }}\n routing {{ request {{ fallback: local }} }}\n}}",
        hosts.path().display(),
        peer.local_addr().unwrap()
    );
    let app = TestApp::new(|config| {
        config.dns = honk_config::parser::parse_dae_config(&source).unwrap().dns;
        config.global.tcp_check_url.clear();
        config.global.udp_check_dns = Some(vec!["127.0.0.1:9".into()]);
        config.global.preconnect_node_count = 0;
        config.global.udp_warm_node_count = 0;
    })
    .await;
    let url = app.url("/api/v1/dns/query?detail=full");
    let rules_url = app.url("/api/v1/dns/rules");
    let send = |body| post(&app.client, &url, body);
    let starting = send(json!({"domain":"owned.test","resolver":"local"})).await;
    assert_eq!(starting.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(starting.headers()["retry-after"], "1");
    let (endpoints, owner) = start_packet_owner(app.control).await;
    error_response(
        send(json!({"domain":"example.test","upstream":"missing","resolver":"local"})).await,
        StatusCode::BAD_REQUEST,
        "invalid_request",
    )
    .await;
    for (field, target) in [
        ("resolver", "missing"),
        ("resolver", "default"),
        ("upstream", "local"),
    ] {
        error_response(
            send(json!({"domain":"example.test",(field):target})).await,
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_value",
        )
        .await;
    }
    for invalid in [json!(""), Value::Null] {
        assert_eq!(
            send(json!({"domain":"example.test","resolver":invalid}))
                .await
                .status(),
            StatusCode::BAD_REQUEST
        );
    }
    let local = response_json(send(json!({"domain":"owned.test","resolver":"LoCaL"})).await).await;
    let row = &local["results"][0];
    assert_eq!(row["route"], json!({"source":"default","rule":null}));
    assert_eq!(row["resolver"], "hosts");
    assert!(row["upstream"].is_null());
    assert_eq!(row["answers"][0]["data"], "192.0.2.31");
    let mut buf = [0; 512];
    assert_eq!(
        peer.try_recv(&mut buf).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    let answer = async {
        let (n, addr) = peer.recv_from(&mut buf).await.unwrap();
        let q = QueryContext::parse(&buf[..n]).unwrap();
        assert_eq!(
            q.qname().unwrap().to_domain_name().as_deref(),
            Some("example.test")
        );
        peer.send_to(
            &make_address_response(&buf[..n], &q, &["192.0.2.47".parse().unwrap()], 60),
            addr,
        )
        .await
        .unwrap();
    };
    let (body, ()) = tokio::join!(
        async {
            response_json(
                send(json!({"domain":"example.test","resolver":"LoCaL","cache_mode":"bypass"}))
                    .await,
            )
            .await
        },
        answer
    );
    let row = &body["results"][0];
    assert_eq!(row["status"], "NOERROR");
    assert_eq!(row["resolver"], "local");
    assert_eq!(row["upstream"], "default");
    assert_eq!(row["answers"][0]["data"], "192.0.2.47");
    assert_eq!(row["route"]["source"], "forced");
    let rules = response_json(
        app.client
            .get(rules_url)
            .bearer_auth(SECRET)
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(rules["request"][0]["upstream"], "local");
    assert_eq!(rules["response"][0]["action"], "accept");
    endpoints.close();
    owner.run().await.unwrap();
    app.server.shutdown().await;
}

#[tokio::test]
async fn cache_pages_keep_canonical_resolver_and_winning_view_after_reload() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let source = format!(
        "dns {{\n upstream {{ default: 'udp://{}' -> direct }}\n resolver {{\n base: default -> ttl(90)\n view: base -> prefer(ipv4) -> project(off)\n second: default -> ttl(30)\n checked: base\n -> response {{\n rcode(3) -> reject(nodata)\n fallback: accept\n }}\n }}\n node_host {{ qname(full: node.test) -> default }}\n routing {{\n sip(192.0.2.1) -> view\n sip(192.0.2.2) -> second\n fallback: base\n }}\n}}",
        socket.local_addr().unwrap()
    );
    let app =
        TestApp::new(|c| c.dns = honk_config::parser::parse_dae_config(&source).unwrap().dns).await;
    let server = tokio::spawn(async move {
        let mut buf = [0; 512];
        loop {
            let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
            let wire = &buf[..n];
            let q = QueryContext::parse(wire).unwrap();
            socket
                .send_to(
                    &make_address_response(wire, &q, &["192.0.2.8".parse().unwrap()], 60),
                    peer,
                )
                .await
                .unwrap();
        }
    });
    let dns = app.control.dns_service();
    let wire = honk_dns::wire::build_dns_query("views.test", 1);
    for (source, expected_ttl) in [("192.0.2.1", 90), ("192.0.2.3", 90), ("192.0.2.2", 30)] {
        let answer = dns
            .resolve_with_context(
                &wire,
                honk_dns::query::DnsRequestMeta::new(Some(source.parse().unwrap()), None),
                honk_dns::query::IngressProfile::Api,
            )
            .await
            .unwrap();
        assert_eq!(
            honk_dns::wire::extract_ips_with_ttl(&answer)[0].1,
            expected_ttl
        );
    }
    let rules = response_json(app.get("/api/v1/dns/rules").send().await.unwrap()).await;
    assert_eq!(rules["routing"][2]["kind"], "fallback");
    assert_eq!(rules["node_host"].as_array().unwrap().len(), 1);
    assert_eq!(
        rules["resolvers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["resolver"] == "checked")
            .unwrap()["response"][1]["kind"],
        "fallback"
    );
    for list in ["request", "response"] {
        assert_eq!(
            rules[list].as_array().unwrap().last().unwrap()["kind"],
            "fallback"
        );
    }
    let path = "/api/v1/dns/cache?name=views.test&limit=1";
    let first = response_json(app.get(path).send().await.unwrap()).await;
    assert_eq!(first["total"], 2);
    let mut config = app.control.published().load().config.as_ref().clone();
    config.dns = Default::default();
    assert!(
        app.control
            .reload_runtime_config(config, Default::default())
            .await
    );
    let next = response_json(
        app.get(&format!(
            "{path}&cursor={}",
            first["next_cursor"].as_str().unwrap()
        ))
        .send()
        .await
        .unwrap(),
    )
    .await;
    let mut names = Vec::new();
    for row in [&first["entries"][0], &next["entries"][0]] {
        names.push(row["resolver"].as_str().unwrap());
        assert_eq!(row["winning_view"], json!({"prefer":"off","project":true}));
    }
    names.sort_unstable();
    assert_eq!(names, ["base", "second"]);
    server.abort();
    let _ = server.await;
    app.shutdown().await;
}
