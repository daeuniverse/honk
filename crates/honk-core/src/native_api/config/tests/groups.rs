use super::*;

pub(super) fn patch(
    fixture: &Fixture,
    group: &Value,
    revision: &str,
    body: &Value,
) -> reqwest::RequestBuilder {
    patch_if_match(fixture, group, &format!("\"{revision}\""), body)
}

fn patch_if_match(
    fixture: &Fixture,
    group: &Value,
    condition: &str,
    body: &Value,
) -> reqwest::RequestBuilder {
    fixture
        .request(
            Method::PATCH,
            &format!("/api/v1/groups/{}/config", group["id"].as_str().unwrap()),
        )
        .header("if-match", condition)
        .header("content-type", "application/json-patch+json")
        .body(body.to_string())
}

#[tokio::test]
async fn group_patch_keeps_source_bytes_and_separates_group_revision_from_disk_hash() {
    let fixture = Fixture::new(Access::Admin, false).await;
    let source_text = "# Explicitly writable include.\r\ngroup {\r\n G { policy: fallback }\r\n G {\r\n  policy: 'fallback' # earlier\r\n  policy: \"selector\" # winner\r\n  final: direct\r\n }\r\n}\r\n";
    std::fs::write(fixture.path("editable.dae"), source_text).unwrap();
    let reload = accepted(fixture.request(Method::POST, RELOAD).send().await.unwrap()).await;
    assert_eq!(fixture.terminal(&reload).await["status"], "succeeded");
    let groups = fixture.get("/api/v1/groups").await;
    let group = &groups[0];
    let before = fixture.get(CONFIG).await;
    let revision = before["revision"].as_str().unwrap();
    let source = source(&before, source_text);
    let body = json!([{ "op":"replace", "path":"/policy", "value":{"kind":"fallback","native":"fallback"} }]);
    let original = disk(fixture.directory.path());
    error(
        patch(
            &fixture,
            group,
            source["content_sha256"].as_str().unwrap(),
            &body,
        )
        .send()
        .await
        .unwrap(),
        StatusCode::PRECONDITION_FAILED,
        "stale_revision",
    )
    .await;
    assert_eq!(disk(fixture.directory.path()), original);
    let failed = json!([{ "op":"replace", "path":"/config/tolerance", "value":100 }, {"op":"test","path":"/config/final_outbound","value":"block"}]);
    error(
        patch(&fixture, group, revision, &failed)
            .send()
            .await
            .unwrap(),
        StatusCode::CONFLICT,
        "state_conflict",
    )
    .await;
    assert_eq!(disk(fixture.directory.path()), original);
    let unsupported =
        json!([{"op":"replace","path":"/config/check_url","value":"ftp://127.0.0.1/"}]);
    error(
        patch(&fixture, group, revision, &unsupported)
            .send()
            .await
            .unwrap(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "unsupported_value",
    )
    .await;
    let excessive = json!(vec![
        json!({"op":"test","path":"/config/final_outbound","value":"direct"});
        33
    ]);
    error(
        patch(&fixture, group, revision, &excessive)
            .send()
            .await
            .unwrap(),
        StatusCode::PAYLOAD_TOO_LARGE,
        "request_too_large",
    )
    .await;
    assert_eq!(disk(fixture.directory.path()), original);
    let external = format!("{source_text}# external editor\r\n");
    std::fs::write(fixture.path("editable.dae"), &external).unwrap();
    // The configuration revision still matches `If-Match`, so the moved source is a conflict.
    error(
        patch(&fixture, group, revision, &body)
            .send()
            .await
            .unwrap(),
        StatusCode::CONFLICT,
        "state_conflict",
    )
    .await;
    assert_eq!(
        std::fs::read_to_string(fixture.path("editable.dae")).unwrap(),
        external
    );
    std::fs::write(fixture.path("editable.dae"), source_text).unwrap();
    let operation = accepted(
        patch(&fixture, group, revision, &body)
            .header("idempotency-key", "group-patch")
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(operation["kind"], "group_update");
    let terminal = fixture.terminal(&operation).await;
    assert_eq!(terminal["status"], "succeeded");
    let expected = source_text.replace("\"selector\"", "\"fallback\"");
    let written = disk(fixture.directory.path());
    assert_eq!(
        std::fs::read_to_string(fixture.path("editable.dae")).unwrap(),
        expected
    );
    for name in ["main.dae", "auth.dae", "locked.dae"] {
        assert_eq!(
            std::fs::read_to_string(fixture.path(name)).unwrap(),
            fixture.originals[name]
        );
    }
    let after = fixture.get(CONFIG).await;
    assert_eq!(terminal["result"]["group_id"], group["id"]);
    assert_eq!(terminal["result"]["config_revision"], after["revision"]);
    assert_ne!(after["revision"], before["revision"]);
    let replay = accepted(
        patch(&fixture, group, revision, &body)
            .header("idempotency-key", "group-patch")
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(replay["operation_id"], operation["operation_id"]);
    assert_eq!(disk(fixture.directory.path()), written);
    error(
        patch(&fixture, group, revision, &body)
            .send()
            .await
            .unwrap(),
        StatusCode::PRECONDITION_FAILED,
        "stale_revision",
    )
    .await;
    let current_group = fixture
        .get(&format!("/api/v1/groups/{}", group["id"].as_str().unwrap()))
        .await;
    assert_eq!(current_group["policy"]["kind"], "fallback");
    assert_eq!(fixture.reloads.load(Ordering::SeqCst), 2);
    fixture.shutdown().await;
}

#[tokio::test]
async fn group_reads_and_patch_wait_for_both_halves_of_publication() {
    use crate::native_api::{catalog, config::Work, groups, types::RequestId};
    use axum::{
        body::{Body, to_bytes},
        http::{Request, Uri},
    };
    let fixture = Fixture::new_custom(Access::Admin, false, |_, files| {
        files.insert("editable.dae", "group { G { policy: fallback } }\n".into());
    })
    .await;
    let state = fixture.state.upgrade().unwrap();
    let sources = &fixture.service.sources;
    let before = fixture.active.load();
    let old = sources.accepted.read().clone();
    std::fs::write(
        fixture.path("editable.dae"),
        "group { G { policy: selector } }\n",
    )
    .unwrap();
    let op = accepted(fixture.request(Method::POST, RELOAD).send().await.unwrap()).await;
    assert_eq!(fixture.terminal(&op).await["status"], "succeeded");
    let after = fixture.active.load();
    let new = sources.accepted.read().clone();
    let revision = sources.revision().unwrap();
    assert_ne!(revision, old.as_ref().unwrap().revision);
    let group = &after.catalog.as_ref().unwrap().groups["G"];
    let id = RequestId("snapshot".into());
    let path = format!("/api/v1/groups/{group}/config");
    let uri: Uri = path.parse().unwrap();
    for sources_first in [true, false] {
        let (sender, mut rx) = mpsc::channel(1);
        let original = fixture.service.sender.lock().replace(sender).unwrap();
        let guard = state.backend.write().await;
        if sources_first {
            fixture.active.update_for_test(|p| *p = (*before).clone());
        } else {
            *sources.accepted.write() = old.clone();
        }
        let request = Request::patch(&path)
            .header("if-match", format!("\"{revision}\""))
            .header("content-type", "application/json-patch+json")
            .body(Body::from(r#"[{"op":"test","path":"/name","value":"G"}]"#))
            .unwrap();
        let mut patch = std::pin::pin!(groups::patch(&state, group, request, &id));
        let mut list = std::pin::pin!(catalog::groups(&state, &uri, &id));
        let mut detail = std::pin::pin!(catalog::group(&state, group, &uri, &id));
        let mut document = std::pin::pin!(catalog::group_config(&state, group, &uri, &id));
        assert!(
            futures::poll!(&mut list).is_pending(),
            "list read a half-published group"
        );
        assert!(
            futures::poll!(&mut detail).is_pending(),
            "detail bypassed publication"
        );
        assert!(
            futures::poll!(&mut document).is_pending(),
            "config bypassed publication"
        );
        assert!(futures::poll!(&mut patch).is_pending());
        assert!(
            matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "PATCH enqueued torn facts"
        );
        fixture.active.update_for_test(|p| *p = (*after).clone());
        *sources.accepted.write() = new.clone();
        drop(guard);
        let read = async |response: axum::response::Response| {
            serde_json::from_slice::<Value>(&to_bytes(response.into_body(), 1 << 20).await.unwrap())
                .unwrap()
        };
        let rows = read(list.await.unwrap()).await;
        assert_eq!(rows[0]["config_revision"], revision);
        assert_eq!(rows[0]["policy"]["kind"], "selector");
        let full = read(detail.await.unwrap()).await;
        assert!(
            !full["capabilities"]["mutable_config"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        let config = document.await.unwrap();
        assert_eq!(config.headers()["etag"], format!("\"{revision}\""));
        assert_eq!(read(config).await["policy"], rows[0]["policy"]);
        assert!(futures::poll!(&mut patch).is_pending());
        let work = rx
            .try_recv()
            .expect("PATCH did not enqueue after publication");
        let Work::GroupPatch {
            patch: captured, ..
        } = &work
        else {
            panic!("wrong operation")
        };
        assert_eq!(captured.revision, revision);
        drop(
            state
                .backend
                .try_write()
                .expect("PATCH held publication while awaiting admission"),
        );
        fixture.service.sender.lock().replace(original);
        drop(work);
        assert!(patch.await.is_err()); // dropped reservation rejects; no disk operation
    }
    drop(state);
    fixture.shutdown().await;
}

#[tokio::test]
async fn group_config_document_carries_the_etag_that_patch_compares() {
    let fixture = Fixture::new(Access::Admin, false).await;
    std::fs::write(
        fixture.path("editable.dae"),
        "group {\n G {\n  policy: selector\n  final: direct\n }\n}\n",
    )
    .unwrap();
    let reload = accepted(fixture.request(Method::POST, RELOAD).send().await.unwrap()).await;
    assert_eq!(fixture.terminal(&reload).await["status"], "succeeded");
    let group = &fixture.get("/api/v1/groups").await[0];
    let path = format!("/api/v1/groups/{}", group["id"].as_str().unwrap());
    let detail = fixture.request(Method::GET, &path).send().await.unwrap();
    assert_eq!(detail.status(), StatusCode::OK);
    assert!(detail.headers().get("etag").is_none());
    let detail: Value = detail.json().await.unwrap();
    let revision = detail["config_revision"].as_str().unwrap();
    let document = fixture
        .request(Method::GET, &format!("{path}/config"))
        .send()
        .await
        .unwrap();
    assert_eq!(document.status(), StatusCode::OK);
    assert_eq!(
        document.headers()["etag"],
        format!("\"{revision}\"").as_str()
    );
    let document: Value = document.json().await.unwrap();
    assert_eq!(
        document,
        json!({"name": detail["name"], "policy": detail["policy"], "config": detail["config"]})
    );
    assert_eq!(document["config"].get("exit"), Some(&Value::Null));
    let body = json!([{"op":"replace","path":"/config/final_outbound","value":"block"}]);
    let legacy = fixture
        .request(Method::PATCH, &path)
        .header("if-match", format!("\"{revision}\""))
        .header("content-type", "application/json-patch+json")
        .body(body.to_string())
        .send()
        .await
        .unwrap();
    assert!(legacy.status().is_client_error());
    let operation = accepted(
        patch(&fixture, group, revision, &body)
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(fixture.terminal(&operation).await["status"], "succeeded");
    let document = fixture
        .request(Method::GET, &format!("{path}/config"))
        .send()
        .await
        .unwrap();
    assert_ne!(
        document.headers()["etag"],
        format!("\"{revision}\"").as_str()
    );
    let document: Value = document.json().await.unwrap();
    assert_eq!(document["config"]["final_outbound"], "block");
    fixture.shutdown().await;
}

#[tokio::test]
async fn group_patch_body_errors_precede_the_stale_revision() {
    let fixture = Fixture::new(Access::Admin, false).await;
    std::fs::write(
        fixture.path("editable.dae"),
        "group {\n G {\n  policy: selector\n  final: direct\n }\n}\n",
    )
    .unwrap();
    let reload = accepted(fixture.request(Method::POST, RELOAD).send().await.unwrap()).await;
    assert_eq!(fixture.terminal(&reload).await["status"], "succeeded");
    let group = &fixture.get("/api/v1/groups").await[0];
    let test = json!({"op":"test","path":"/config/final_outbound","value":"direct"});
    for (body, status, code) in [
        (json!([]), StatusCode::BAD_REQUEST, "invalid_request"),
        (json!({}), StatusCode::BAD_REQUEST, "invalid_request"),
        (
            json!([test, {"op":"merge","path":"/policy","value":null}]),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            json!([{"op":"replace","path":"/config/tolerance"}]),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            json!([{"op":"move","path":"/config/tolerance"}]),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            json!([{"op":"remove","path":"/config/members"}]),
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_value",
        ),
        (
            json!(vec![test.clone(); 33]),
            StatusCode::PAYLOAD_TOO_LARGE,
            "request_too_large",
        ),
    ] {
        error(
            patch(&fixture, group, "stale", &body).send().await.unwrap(),
            status,
            code,
        )
        .await;
    }
    error(
        patch(&fixture, group, "stale", &json!([test]))
            .send()
            .await
            .unwrap(),
        StatusCode::PRECONDITION_FAILED,
        "stale_revision",
    )
    .await;
    fixture.shutdown().await;
}

#[tokio::test]
async fn group_patch_evaluates_a_malformed_or_wildcard_if_match() {
    let fixture = Fixture::new(Access::Admin, false).await;
    std::fs::write(
        fixture.path("editable.dae"),
        "group {\n G {\n  policy: selector\n  final: direct\n }\n}\n",
    )
    .unwrap();
    let reload = accepted(fixture.request(Method::POST, RELOAD).send().await.unwrap()).await;
    assert_eq!(fixture.terminal(&reload).await["status"], "succeeded");
    let group = &fixture.get("/api/v1/groups").await[0];
    let original = disk(fixture.directory.path());
    let change =
        json!([{"op":"replace","path":"/policy","value":{"kind":"fallback","native":"fallback"}}]);
    for condition in ["\"PRIVATE", "W/", "\"a\" \"b\""] {
        let malformed = error(
            patch_if_match(&fixture, group, condition, &change)
                .send()
                .await
                .unwrap(),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        )
        .await;
        assert_eq!(
            malformed["error"]["details"],
            json!({"header":"if-match","kind":"malformed"})
        );
        assert!(!malformed.to_string().contains("PRIVATE"), "{malformed}");
    }
    assert_eq!(disk(fixture.directory.path()), original);
    // `*` holds for any revision, so a failed `test` is a conflict where a stale tag is a 412.
    let failed = json!([{"op":"test","path":"/config/final_outbound","value":"block"}]);
    error(
        patch(&fixture, group, "stale", &failed)
            .send()
            .await
            .unwrap(),
        StatusCode::PRECONDITION_FAILED,
        "stale_revision",
    )
    .await;
    error(
        patch_if_match(&fixture, group, "*", &failed)
            .send()
            .await
            .unwrap(),
        StatusCode::CONFLICT,
        "state_conflict",
    )
    .await;
    assert_eq!(disk(fixture.directory.path()), original);
    let operation = accepted(
        patch_if_match(&fixture, group, "*", &change)
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(fixture.terminal(&operation).await["status"], "succeeded");
    assert_ne!(disk(fixture.directory.path()), original);
    fixture.shutdown().await;
}

#[tokio::test]
async fn group_patch_without_writable_source_is_unsupported() {
    let fixture = Fixture::new(Access::Metadata, false).await;
    let refused = error(
        patch(
            &fixture,
            &json!({"id":"any-group"}),
            "revision",
            &json!([{"op":"replace","path":"/config/tolerance","value":100}]),
        )
        .send()
        .await
        .unwrap(),
        StatusCode::NOT_FOUND,
        "capability_not_supported",
    )
    .await;
    assert_eq!(
        refused["error"]["details"],
        json!({"reason":"writes_disabled"})
    );
    fixture.shutdown().await;
}

#[tokio::test]
async fn group_patch_in_credential_source_keeps_the_declaration() {
    let fixture = Fixture::new_custom(Access::Admin, false, |_, files| {
        files
            .get_mut("auth.dae")
            .unwrap()
            .push_str("group {\n L {\n  policy: selector\n  final: direct\n }\n}\n");
    })
    .await;
    let group = &fixture.get("/api/v1/groups").await[0];
    let detail = fixture
        .get(&format!("/api/v1/groups/{}", group["id"].as_str().unwrap()))
        .await;
    assert_ne!(detail["capabilities"]["mutable_config"], json!([]));
    let operation = accepted(
        patch(
            &fixture,
            group,
            detail["config_revision"].as_str().unwrap(),
            &json!([{"op":"replace","path":"/config/final_outbound","value":"block"}]),
        )
        .send()
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(fixture.terminal(&operation).await["status"], "succeeded");
    assert_eq!(
        std::fs::read_to_string(fixture.path("auth.dae")).unwrap(),
        fixture.originals["auth.dae"].replace("final: direct", "final: 'block'")
    );
    fixture.shutdown().await;
}

#[tokio::test]
async fn group_patch_check_url_rewrites_the_source_and_reregisters_the_probe() {
    let fixture = Fixture::new(Access::Admin, false).await;
    let source_text = "# Explicitly writable include.\ngroup {\n G {\n  policy: fallback\n  check_url: 'http://old.test/' # replaced\n }\n}\n";
    std::fs::write(fixture.path("editable.dae"), source_text).unwrap();
    let reload = accepted(fixture.request(Method::POST, RELOAD).send().await.unwrap()).await;
    assert_eq!(fixture.terminal(&reload).await["status"], "succeeded");
    let group = &fixture.get("/api/v1/groups").await[0];
    let path = format!("/api/v1/groups/{}", group["id"].as_str().unwrap());
    let detail = fixture.get(&path).await;
    assert!(
        detail["capabilities"]["mutable_config"]
            .as_array()
            .unwrap()
            .contains(&json!("check_url"))
    );
    assert_eq!(detail["config"]["check_url"], "http://old.test/");
    let revision = detail["config_revision"].as_str().unwrap();
    let invalid =
        json!([{"op":"replace","path":"/config/check_url","value":"https://user@new.test/"}]);
    error(
        patch(&fixture, group, revision, &invalid)
            .send()
            .await
            .unwrap(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "unsupported_value",
    )
    .await;
    // PATCH writes the normalized form, so the source, GET, `test` and the probe agree.
    let mut previous = "http://old.test/";
    for (url, written) in [
        ("http://example.test", "http://example.test/"),
        ("https://example.test/p#frag", "https://example.test/p"),
        ("http://Example.Test:80/x", "http://example.test/x"),
    ] {
        let revision = fixture.get(&path).await["config_revision"]
            .as_str()
            .unwrap()
            .to_owned();
        let body = json!([
            {"op":"test","path":"/config/check_url","value":previous},
            {"op":"replace","path":"/config/check_url","value":url}
        ]);
        let operation = accepted(
            patch(&fixture, group, &revision, &body)
                .send()
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(fixture.terminal(&operation).await["status"], "succeeded");
        assert_eq!(
            std::fs::read_to_string(fixture.path("editable.dae")).unwrap(),
            source_text.replace("http://old.test/", written)
        );
        assert_eq!(fixture.get(&path).await["config"]["check_url"], written);
        let state = fixture.state.upgrade().unwrap();
        assert_eq!(
            state.alive_set.group_check_urls(),
            vec![("G".to_owned(), written.to_owned())]
        );
        previous = url;
    }
}

#[tokio::test]
async fn score_group_reports_and_accepts_no_tolerance() {
    let fixture = Fixture::new(Access::Admin, false).await;
    let source_text = "# Explicitly writable include.\ngroup {\n S {\n  policy: score\n }\n}\n";
    std::fs::write(fixture.path("editable.dae"), source_text).unwrap();
    let reload = accepted(fixture.request(Method::POST, RELOAD).send().await.unwrap()).await;
    assert_eq!(fixture.terminal(&reload).await["status"], "succeeded");
    let group = &fixture.get("/api/v1/groups").await[0];
    let detail = fixture
        .get(&format!("/api/v1/groups/{}", group["id"].as_str().unwrap()))
        .await;
    assert_eq!(detail["policy"]["kind"], "score");
    assert_eq!(detail["config"]["tolerance"], Value::Null);
    let mutable = detail["capabilities"]["mutable_config"].as_array().unwrap();
    assert!(mutable.contains(&json!("policy")));
    assert!(!mutable.contains(&json!("tolerance")));
    let original = disk(fixture.directory.path());
    error(
        patch(
            &fixture,
            group,
            detail["config_revision"].as_str().unwrap(),
            &json!([{"op":"replace","path":"/config/tolerance","value":100}]),
        )
        .send()
        .await
        .unwrap(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "unsupported_value",
    )
    .await;
    assert_eq!(disk(fixture.directory.path()), original);
    fixture.shutdown().await;
}

#[tokio::test]
async fn automatic_group_pin_is_reported_and_cleared_per_network() {
    let fixture = Fixture::new_custom(Access::Metadata, false, |_, files| {
        files.insert(
            "editable.dae",
            "node {\n a: 'socks5://127.0.0.1:1081'\n b: 'socks5://127.0.0.1:1082'\n}\ngroup {\n auto {\n  filter: name(a, b)\n  policy: fallback\n }\n manual {\n  filter: name(a, b)\n  policy: select\n }\n}\n"
                .into(),
        );
    })
    .await;
    let groups = fixture.get("/api/v1/groups").await;
    let id = |name: &str| {
        groups
            .as_array()
            .unwrap()
            .iter()
            .find(|group| group["name"] == name)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let (auto, manual) = (id("auto"), id("manual"));
    let group = fixture.get(&format!("/api/v1/groups/{auto}")).await;
    assert_eq!(group["capabilities"]["can_override"], true);
    let member = group["members"]
        .as_array()
        .unwrap()
        .iter()
        .find(|member| member["name"] == "b")
        .unwrap()["id"]
        .clone();
    let selection = format!("/api/v1/groups/{auto}/selection");
    let pinned = ok(fixture
        .request(Method::PUT, &selection)
        .header("content-type", "application/json")
        .body(json!({ "member_id": member, "network": "both" }).to_string())
        .send()
        .await
        .unwrap())
    .await;
    assert_eq!(pinned["source"], "override");
    let group = fixture.get(&format!("/api/v1/groups/{auto}")).await;
    for network in ["tcp", "udp"] {
        let current = &group["runtime"]["selection"][network];
        assert_eq!(current["member_id"], member);
        assert_eq!(current["source"], "override");
    }

    let clear = |query: &'static str, path: &str| {
        fixture.request(Method::DELETE, &format!("{path}{query}"))
    };
    let cleared = ok(clear("?network=tcp", &selection).send().await.unwrap()).await;
    assert_eq!(cleared["network"], "tcp");
    assert_ne!(cleared["selection"]["tcp"]["source"], "override");
    assert_eq!(cleared["selection"]["udp"]["member_id"], member);
    assert_eq!(cleared["selection"]["udp"]["source"], "override");
    assert_ne!(cleared["selection_revision"], pinned["selection_revision"]);
    let again = ok(clear("?network=tcp", &selection).send().await.unwrap()).await;
    assert_eq!(again["selection"], cleared["selection"]);
    assert_eq!(again["selection_revision"], cleared["selection_revision"]);

    let manual = fixture.get(&format!("/api/v1/groups/{manual}")).await;
    assert_eq!(manual["capabilities"]["can_override"], false);
    error(
        clear(
            "",
            &format!(
                "/api/v1/groups/{}/selection",
                manual["id"].as_str().unwrap()
            ),
        )
        .send()
        .await
        .unwrap(),
        StatusCode::CONFLICT,
        "state_conflict",
    )
    .await;

    // The UDP pin still stands; an activation drops it.
    let reload = accepted(fixture.request(Method::POST, RELOAD).send().await.unwrap()).await;
    assert_eq!(fixture.terminal(&reload).await["status"], "succeeded");
    let group = fixture.get(&format!("/api/v1/groups/{auto}")).await;
    for network in ["tcp", "udp"] {
        assert_ne!(group["runtime"]["selection"][network]["source"], "override");
    }
    fixture.shutdown().await;
}

#[tokio::test]
async fn group_config_reports_unset_options_as_null_and_null_clears_them() {
    let fixture = Fixture::new(Access::Admin, false).await;
    let source_text = "# Explicitly writable include.\ngroup {\n U {\n  policy: urltest\n }\n}\n";
    std::fs::write(fixture.path("editable.dae"), source_text).unwrap();
    let reload = accepted(fixture.request(Method::POST, RELOAD).send().await.unwrap()).await;
    assert_eq!(fixture.terminal(&reload).await["status"], "succeeded");
    let group = &fixture.get("/api/v1/groups").await[0];
    let path = format!("/api/v1/groups/{}", group["id"].as_str().unwrap());
    let edit = |body: Value| {
        let (fixture, group, path) = (&fixture, group, &path);
        async move {
            let revision = fixture.get(path).await["config_revision"]
                .as_str()
                .unwrap()
                .to_owned();
            let operation = accepted(
                patch(fixture, group, &revision, &body)
                    .send()
                    .await
                    .unwrap(),
            )
            .await;
            assert_eq!(fixture.terminal(&operation).await["status"], "succeeded");
            fixture.get(path).await["config"].take()
        }
    };
    // Honk still applies its defaults; the group itself sets neither option.
    let mut detail = fixture.get(&path).await;
    let mutable = detail["capabilities"]["mutable_config"].as_array().unwrap();
    assert!(mutable.contains(&json!("tolerance")));
    let config = detail["config"].take();
    assert_eq!(config["tolerance"], Value::Null);
    assert_eq!(config["interrupt_connections"], Value::Null);
    let config = edit(json!([
        {"op":"test","path":"/config/interrupt_connections","value":null},
        {"op":"replace","path":"/config/interrupt_connections","value":false},
        {"op":"test","path":"/config/tolerance","value":null},
        {"op":"replace","path":"/config/tolerance","value":50}
    ]))
    .await;
    assert_eq!(config["interrupt_connections"], false);
    assert_eq!(config["tolerance"], 50);
    let config = edit(json!([
        {"op":"replace","path":"/config/interrupt_connections","value":null},
        {"op":"copy","from":"/config/interrupt_connections","path":"/config/tolerance"}
    ]))
    .await;
    assert_eq!(config["interrupt_connections"], Value::Null);
    assert_eq!(config["tolerance"], Value::Null);
    assert_eq!(
        std::fs::read_to_string(fixture.path("editable.dae")).unwrap(),
        source_text
    );
}

#[tokio::test]
async fn groups_list_in_declaration_order() {
    let fixture = Fixture::new(Access::Admin, false).await;
    let source_text = "group {\n zeta { policy: fallback }\n alpha { policy: fallback }\n mid { policy: fallback }\n alpha { policy: fallback }\n}\n";
    std::fs::write(fixture.path("editable.dae"), source_text).unwrap();
    let reload = accepted(fixture.request(Method::POST, RELOAD).send().await.unwrap()).await;
    assert_eq!(fixture.terminal(&reload).await["status"], "succeeded");
    let groups = fixture.get("/api/v1/groups").await;
    let names: Vec<_> = groups
        .as_array()
        .unwrap()
        .iter()
        .map(|group| group["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["zeta", "mid", "alpha"]);
}

async fn named_group(fixture: &Fixture, name: &str) -> Value {
    let rows = fixture.get("/api/v1/groups").await;
    let id = rows
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == name)
        .unwrap()["id"]
        .as_str()
        .unwrap();
    fixture.get(&format!("/api/v1/groups/{id}")).await
}

async fn group_edit(fixture: &Fixture, group: &Value, body: Value) -> Response {
    patch(
        fixture,
        group,
        group["config_revision"].as_str().unwrap(),
        &body,
    )
    .send()
    .await
    .unwrap()
}

#[tokio::test]
async fn static_member_ids_round_trip_duplicate_names_and_subgroups() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = origin.local_addr().unwrap();
    let feed = tokio::spawn(async move {
        let (mut s, _) = origin.accept().await.unwrap();
        let mut headers = Vec::new();
        while !headers.ends_with(b"\r\n\r\n") {
            headers.push(s.read_u8().await.unwrap());
        }
        let body = "socks5://127.0.0.1:11301#shared\nsocks5://127.0.0.1:11302#ambiguous\nsocks5://127.0.0.1:11303#ambiguous";
        s.write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    });
    let fixture = Fixture::new_custom(Access::Admin, false, |_, files| {
        files.insert("editable.dae", format!("node {{\n shared: 'socks5://127.0.0.1:11300'\n anchor: 'socks5://127.0.0.1:11304'\n}}\nsubscription {{ feed: 'http://{address}/nodes' {{\n route: direct\n interval: 0s\n }} }}\ngroup {{\n Child {{ filter: name('anchor') }}\n Other|Child {{ filter: name('anchor') }}\n G {{\n  filter: subtag('feed') # keep\n  filter: name(regex: '^anchor$')\n  default: anchor\n }}\n}}\n"));
    }).await;
    timeout(WAIT, feed).await.unwrap().unwrap();
    reload(&fixture).await;
    let id = |port| {
        honk_config::node::Node::from_share_link(&format!("socks5://127.0.0.1:{port}"))
            .unwrap()
            .id
            .to_string()
    };
    let (inline, provider, ambiguous, anchor) = (id(11300), id(11301), id(11302), id(11304));
    let direct = Config::builtin_direct_node().id.to_string();
    let block = Config::builtin_block_node().id.to_string();
    let g = named_group(&fixture, "G").await;
    let summaries = fixture.get("/api/v1/groups").await;
    let summary = summaries
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == g["id"])
        .unwrap();
    assert_eq!(summary["source"], g["source"]);
    assert_eq!(
        g["source"]["content_sha256"],
        sha256(&fixture.originals["editable.dae"])
    );
    assert!(
        g["source"]["span"]["end_line"].as_u64().unwrap()
            > g["source"]["span"]["start_line"].as_u64().unwrap()
    );
    let child = named_group(&fixture, "Child").await["id"].take();
    let unrepresentable = named_group(&fixture, "Other|Child").await["id"].take();
    let ids = g["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].clone())
        .collect::<Vec<_>>();
    assert_eq!(g["config"]["member_ids"], json!(ids));
    assert_eq!(g["config"]["default_member_id"], anchor);
    assert!(ids.contains(&json!(provider)) && ids.contains(&json!(ambiguous)));
    for field in ["name", "member_ids"] {
        assert!(
            g["capabilities"]["mutable_config"]
                .as_array()
                .unwrap()
                .contains(&json!(field))
        );
    }
    let set = |ids: Value| json!({"op":"replace","path":"/config/member_ids","value":ids});
    let change_default =
        |id: Value| json!({"op":"replace","path":"/config/default_member_id","value":id});
    let original = disk(fixture.directory.path());
    for ops in [
        json!([set(json!([ambiguous, anchor]))]),
        json!([set(json!([]))]),
        json!([set(Value::Null)]),
        json!([{"op":"remove","path":"/config/member_ids"}]),
        json!([set(json!([direct, direct]))]),
        json!([set(json!([g["id"]]))]),
        json!([set(json!([uuid::Uuid::nil()]))]),
        json!([set(json!([unrepresentable, anchor]))]),
        json!([set(json!([child, direct]))]),
    ] {
        error(
            group_edit(&fixture, &g, ops).await,
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_value",
        )
        .await;
        assert_eq!(disk(fixture.directory.path()), original);
    }
    let requested = json!([child, block, provider, inline, direct]);
    let operation = accepted(group_edit(&fixture, &g, json!([
        {"op":"test","path":"/name","value":"G"}, {"op":"test","path":"/config/member_ids","value":ids},
        change_default(json!(direct)), set(requested.clone()), {"op":"replace","path":"/name","value":"Static"}
    ])).await).await;
    let done = fixture.terminal(&operation).await;
    assert_eq!(done["status"], "succeeded", "{done}");
    let g = named_group(&fixture, "Static").await;
    assert_eq!(done["result"]["group_id"], g["id"]);
    assert_eq!(g["config"]["default_member_id"], direct);
    let set_of = |ids: &Value| {
        ids.as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_owned())
            .collect::<std::collections::BTreeSet<_>>()
    };
    assert_eq!(set_of(&g["config"]["member_ids"]), set_of(&requested));
    let text = std::fs::read_to_string(fixture.path("editable.dae")).unwrap();
    let filters: Vec<_> = text
        .split(" Static {")
        .nth(1)
        .unwrap()
        .lines()
        .filter_map(|line| line.trim().strip_prefix("filter: "))
        .collect();
    assert_eq!(
        filters,
        [
            "group('Child') # keep",
            "name('block')",
            "subtag('feed') && name('shared')",
            "!subtag(regex: '.+') && name('shared')",
            "name('direct')"
        ]
    );
    let done = accepted(
        group_edit(
            &fixture,
            &g,
            json!([set(json!([provider])), change_default(Value::Null)]),
        )
        .await,
    )
    .await;
    assert_eq!(fixture.terminal(&done).await["status"], "succeeded");
    let final_group = named_group(&fixture, "Static").await;
    assert_eq!(final_group["config"]["member_ids"], json!([provider]));
    assert_eq!(final_group["config"]["default_member_id"], Value::Null);
    fixture.shutdown().await;
}

#[tokio::test]
async fn group_rename_fences_all_sources_and_returns_reachable_id() {
    fn setup(_: &Path, files: &mut HashMap<&'static str, String>) {
        let main = files.get_mut("main.dae").unwrap();
        main.push_str("group { Old { filter: name('direct') } } # Old stays\nrouting {\n dport(81) -> Old(must) # Old stays\n fallback: Old\n}\nassets {\n route: Old\n geodata { route: direct }\n ui { route: direct }\n}\n");
        files.insert("editable.dae", "group {\r\n Old { filter: name('block') }\r\n Other {}\r\n Parent {\r\n  filter: group('Other|Old') # Old stays\r\n  default: 'Old'\r\n  final: Old\r\n }\r\n}\r\n".into());
        files.insert("locked.dae", "subscription { feed: {\n url: 'http://127.0.0.1:1/Old'\n download_detour: Old\n } }\ndns { upstream { default: 'udp://127.0.0.1:53' -> Old } }\n".into());
    }
    let rename = |name: &str| json!([{"op":"test","path":"/name","value":"Old"},{"op":"replace","path":"/name","value":name}]);
    for db in [false, true] {
        let fixture = if db {
            Fixture::new_db_custom(Access::Admin, setup).await
        } else {
            Fixture::new_custom(Access::Admin, false, setup).await
        };
        let old = named_group(&fixture, "Old").await;
        for invalid in ["direct", "block", "routing", "Parent", "", "x\ny", SECRET] {
            error(
                group_edit(&fixture, &old, rename(invalid)).await,
                StatusCode::UNPROCESSABLE_ENTITY,
                "unsupported_value",
            )
            .await;
        }
        let op = accepted(group_edit(&fixture, &old, rename("New")).await).await;
        let done = fixture.terminal(&op).await;
        assert_eq!(done["status"], "succeeded", "{done}");
        let id = done["result"]["group_id"].as_str().unwrap();
        assert_ne!(old["id"], id);
        let group = fixture.get(&format!("/api/v1/groups/{id}")).await;
        assert_eq!(group["name"], "New");
        assert_eq!(group["config_revision"], done["result"]["config_revision"]);
        let parent = named_group(&fixture, "Parent").await;
        assert_eq!(parent["config"]["default_member_id"], id);
        assert_eq!(parent["config"]["final_outbound"], "New");
        error(
            fixture
                .request(
                    Method::GET,
                    &format!("/api/v1/groups/{}", old["id"].as_str().unwrap()),
                )
                .send()
                .await
                .unwrap(),
            StatusCode::NOT_FOUND,
            "resource_not_found",
        )
        .await;
        let active = fixture.active.load().config.clone();
        assert!(active.groups.iter().all(|g| g.name != "Old"));
        assert_eq!(active.groups.iter().filter(|g| g.name == "New").count(), 2);
        assert_eq!(active.routing.default_outbound, "New");
        assert_eq!(active.routing.rules[0].outbound.as_str(), "New");
        assert!(active.routing.rules[0].must);
        assert_eq!(active.assets.route, "New");
        assert_eq!(active.subscriptions[0].download_detour, "New");
        assert_eq!(active.dns.upstream[0].outbound.as_deref(), Some("New"));
        drop(active);
        let expected = [
            (
                "main.dae",
                fixture.originals["main.dae"]
                    .replace(" Old {", " New {")
                    .replace("-> Old(must)", "-> New(must)")
                    .replace("fallback: Old", "fallback: New")
                    .replace("route: Old", "route: New"),
            ),
            (
                "editable.dae",
                fixture.originals["editable.dae"]
                    .replace(" Old {", " New {")
                    .replace("Other|Old", "Other|New")
                    .replace("default: 'Old'", "default: 'New'")
                    .replace("final: Old", "final: New"),
            ),
            (
                "locked.dae",
                fixture.originals["locked.dae"]
                    .replace("download_detour: Old", "download_detour: New")
                    .replace("-> Old", "-> New"),
            ),
        ];
        if let Some(store) = &fixture.database {
            assert_eq!(store.cached_head(), Some((2, Some(1))));
            let loaded = store.load(&HashMap::new(), &mut Vec::new()).unwrap();
            for (file, text) in expected {
                let source = loaded
                    .sources
                    .iter()
                    .find(|s| s.path.ends_with(file))
                    .unwrap();
                assert_eq!(source.content.as_ref(), text);
                assert_eq!(
                    std::fs::read_to_string(fixture.path("etc").join(file)).unwrap(),
                    fixture.originals[file]
                );
            }
        } else {
            for (file, text) in expected {
                assert_eq!(std::fs::read_to_string(fixture.path(file)).unwrap(), text);
            }
        }
        fixture.shutdown().await;
    }

    let fixture = Fixture::new_custom(Access::Admin, false, |root, files| {
        setup(root, files);
        files
            .get_mut("locked.dae")
            .unwrap()
            .push_str("experimental { clash_api { secret: 'clash-secret-token' } }\n");
    })
    .await;
    let old = named_group(&fixture, "Old").await;
    let op = accepted(group_edit(&fixture, &old, rename("New")).await).await;
    assert_eq!(fixture.terminal(&op).await["status"], "succeeded");
    assert_eq!(
        std::fs::read_to_string(fixture.path("locked.dae")).unwrap(),
        fixture.originals["locked.dae"]
            .replace("download_detour: Old", "download_detour: New")
            .replace("-> Old", "-> New")
    );
    fixture.shutdown().await;

    let fixture = Fixture::new_custom(Access::Admin, false, |root, files| {
        setup(root, files);
        files
            .get_mut("locked.dae")
            .unwrap()
            .push_str("experimental { clash_api { secret: 'detour: NewProxy' } }\n");
    })
    .await;
    let old = named_group(&fixture, "Old").await;
    let original = disk(fixture.directory.path());
    let refused = error(
        group_edit(&fixture, &old, rename("NewProxy")).await,
        StatusCode::UNPROCESSABLE_ENTITY,
        "unsupported_value",
    )
    .await;
    assert_eq!(
        refused["error"]["details"],
        json!({"field":"name","reason":"listener_secret_in_content"})
    );
    assert_eq!(disk(fixture.directory.path()), original);
    fixture.shutdown().await;

    let fixture = Fixture::new_custom(Access::Admin, false, |root, files| {
        setup(root, files);
        let main = files.get_mut("main.dae").unwrap();
        *main = main.replace(" geodata { route: direct }\n", "");
    })
    .await;
    let old = named_group(&fixture, "Old").await;
    let original = disk(fixture.directory.path());
    error(
        group_edit(&fixture, &old, rename("New")).await,
        StatusCode::UNPROCESSABLE_ENTITY,
        "unsupported_value",
    )
    .await;
    assert_eq!(disk(fixture.directory.path()), original);
    fixture.shutdown().await;

    let fixture = Fixture::new_custom(Access::Admin, false, setup).await;
    let old = named_group(&fixture, "Old").await;
    let service = Arc::clone(&fixture.service);
    let second = fixture.path("editable.dae");
    *fixture.service.before_replace.lock() = Some(Box::new(move || {
        *service.before_replace.lock() = Some(Box::new(move || {
            std::fs::write(second, "# concurrent editor\n").unwrap()
        }));
    }));
    let partial = group_edit(&fixture, &old, rename("New")).await;
    assert!(partial.headers().get("retry-after").is_none());
    let partial = error(
        partial,
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
    )
    .await;
    assert_eq!(
        partial["error"]["details"],
        json!({"stage":"partial_replace","written":true,"committed":false})
    );
    assert!(
        std::fs::read_to_string(fixture.path("main.dae"))
            .unwrap()
            .contains("fallback: New")
    );
    assert_eq!(
        std::fs::read_to_string(fixture.path("editable.dae")).unwrap(),
        "# concurrent editor\n"
    );
    assert_eq!(
        std::fs::read_to_string(fixture.path("locked.dae")).unwrap(),
        fixture.originals["locked.dae"]
    );
    assert_eq!(named_group(&fixture, "Old").await["id"], old["id"]);
    assert_eq!(fixture.reloads.load(Ordering::SeqCst), 0);
    fixture.shutdown().await;
}

const GROUPS: &str = "/api/v1/groups";

fn new_group(name: &str, node: &str) -> Value {
    json!({"name":name,"policy":{"kind":"selector","native":"selector"},"member_ids":[node]})
}

#[tokio::test]
async fn create_group_publishes_exact_members_and_settings_in_main() {
    let fixture = Fixture::new_custom(Access::Admin,false,|_,files| {
        files.insert("editable.dae", "node {\n leaf: 'socks5://127.0.0.1:11401'\n hub: 'socks5://127.0.0.1:11402'\n}\ngroup { Child { filter: name('leaf') } }\n".into());
    }).await;
    let child = named_group(&fixture, "Child").await;
    let node = child["config"]["member_ids"][0].as_str().unwrap();
    let input = json!({"name":"Work group","policy":{"kind":"urltest","native":"urltest"},"member_ids":[node,child["id"]],"default_member_id":node,"exit":"hub","final_outbound":"block","tolerance":73,"idle_timeout":600,"interrupt_connections":true,"check_url":"http://127.0.0.1:9/health"});
    assert_eq!(
        fixture.get("/api/v1/capabilities").await["resources"]["groups"]["can_create"],
        true
    );
    let made = created(
        fixture
            .request(Method::POST, GROUPS)
            .json(&input)
            .send()
            .await
            .unwrap(),
        "groups",
    )
    .await;
    let now = named_group(&fixture, "Work group").await;
    assert_eq!(made["id"], now["id"]);
    assert_eq!(made["config_revision"], now["config_revision"]);
    assert_eq!(made["config"], now["config"]);
    assert_eq!(made["policy"], input["policy"]);
    for field in [
        "exit",
        "final_outbound",
        "default_member_id",
        "tolerance",
        "idle_timeout",
        "interrupt_connections",
        "check_url",
    ] {
        assert_eq!(made["config"][field], input[field], "{field}");
    }
    assert_eq!(made["members"].as_array().unwrap().len(), 2);
    for id in input["member_ids"].as_array().unwrap() {
        assert!(
            made["config"]["member_ids"]
                .as_array()
                .unwrap()
                .contains(id)
        );
    }
    assert!(
        made["capabilities"]["mutable_config"]
            .as_array()
            .unwrap()
            .contains(&json!("exit"))
    );
    assert!(made["runtime"]["health"].is_array());
    assert!(
        std::fs::read_to_string(fixture.path("main.dae"))
            .unwrap()
            .contains("Work group {")
    );
    assert_eq!(
        std::fs::read_to_string(fixture.path("editable.dae")).unwrap(),
        fixture.originals["editable.dae"]
    );
    fixture.shutdown().await;
}

#[tokio::test]
async fn create_group_rejects_cross_source_duplicates_and_empty_members_without_writing() {
    let fixture = Fixture::new_custom(Access::Admin, false, |_, files| {
        files.insert(
            "editable.dae",
            "group { Taken { filter: name('direct') } }\n".into(),
        );
    })
    .await;
    let before = fixture.get(CONFIG).await;
    let files = disk(fixture.directory.path());
    let direct = Config::builtin_direct_node().id.to_string();
    for (field, value, status, code) in [
        (
            "name",
            json!("Taken"),
            StatusCode::CONFLICT,
            "state_conflict",
        ),
        (
            "member_ids",
            json!([]),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            "member_ids",
            json!([direct, direct]),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            "member_ids",
            json!([uuid::Uuid::nil()]),
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_value",
        ),
        (
            "name",
            json!("direct"),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            "name",
            json!("block"),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            "name",
            json!("must_rules"),
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_value",
        ),
        (
            "name",
            json!("must_direct"),
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_value",
        ),
        (
            "name",
            json!("asis"),
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_value",
        ),
        (
            "name",
            json!(format!("g-{SECRET}")),
            StatusCode::FORBIDDEN,
            "permission_denied",
        ),
        (
            "exit",
            json!("absent-node"),
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_value",
        ),
        (
            "exit",
            json!("block"),
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_value",
        ),
        (
            "tolerance",
            json!(42),
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_value",
        ),
        (
            "idle_timeout",
            json!(-1),
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_value",
        ),
        (
            "default_member_id",
            json!(uuid::Uuid::nil()),
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_value",
        ),
        (
            "check_url",
            json!("ftp://example.test/path"),
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_value",
        ),
        (
            "unexpected",
            json!(true),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
    ] {
        let mut body = new_group("Candidate", &direct);
        body[field] = value;
        let response = fixture
            .request(Method::POST, GROUPS)
            .json(&body)
            .send()
            .await
            .unwrap();
        error(response, status, code).await;
    }
    assert_eq!(fixture.get(CONFIG).await, before);
    assert_eq!(disk(fixture.directory.path()), files);
    fixture.shutdown().await;
}

#[tokio::test]
async fn create_group_respects_main_source_permissions_and_revision_fence() {
    let direct = Config::builtin_direct_node().id.to_string();
    let body = new_group("Work", &direct);
    let fixture = Fixture::new(Access::Admin, false).await;
    let (entered, resume) = fixture.pause_before_replace();
    let send = fixture.request(Method::POST, GROUPS).json(&body).send();
    let original = &fixture.originals["main.dae"];
    let external = format!("{original}# manual edit\n");
    let alter = async {
        entered.await.unwrap();
        std::fs::write(fixture.path("main.dae"), &external).unwrap();
        resume.send(()).unwrap();
    };
    let (response, ()) = tokio::join!(send, alter);
    error(response.unwrap(), StatusCode::CONFLICT, "state_conflict").await;
    assert_eq!(
        std::fs::read_to_string(fixture.path("main.dae")).unwrap(),
        external
    );
    assert_eq!(fixture.get(GROUPS).await, json!([]));
    fixture.shutdown().await;
    for access in [Access::Metadata, Access::Anonymous] {
        let fixture = Fixture::new(access, false).await;
        assert_eq!(
            fixture.get("/api/v1/capabilities").await["resources"]["groups"]["can_create"],
            false
        );
        error(
            fixture
                .request(Method::POST, GROUPS)
                .json(&body)
                .send()
                .await
                .unwrap(),
            StatusCode::FORBIDDEN,
            "permission_denied",
        )
        .await;
        fixture.shutdown().await;
    }
    let fixture = Fixture::new_custom(Access::Admin, false, |_, files| {
        files
            .get_mut("main.dae")
            .unwrap()
            .push_str(&format!("# {SECRET}\n"));
    })
    .await;
    assert_eq!(
        fixture.get("/api/v1/capabilities").await["resources"]["groups"]["can_create"],
        true
    );
    created(
        fixture
            .request(Method::POST, GROUPS)
            .json(&body)
            .send()
            .await
            .unwrap(),
        "groups",
    )
    .await;
    assert!(
        std::fs::read_to_string(fixture.path("main.dae"))
            .unwrap()
            .starts_with(&fixture.originals["main.dae"])
    );
    fixture.shutdown().await;
}

#[tokio::test]
async fn affinity_patch_round_trips_on_every_policy() {
    let policies = ["selector", "urltest", "fallback", "loadbalance", "score"];
    let fixture = Fixture::new_custom(Access::Admin, false, |_, files| {
        let groups: String = policies
            .iter()
            .enumerate()
            .map(|(i, p)| format!(" G{i} {{\n  policy: {p}\n  final: direct\n }}\n"))
            .collect();
        files.insert("editable.dae", format!("group {{\n{groups}}}\n"));
    })
    .await;
    let path = "/config/tcp_udp_affinity";
    let other = "/config/interrupt_connections";
    for (i, group) in fixture
        .get("/api/v1/groups")
        .await
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        let url = format!("/api/v1/groups/{}", group["id"].as_str().unwrap());
        let mut detail = fixture.get(&url).await;
        assert!(
            detail["capabilities"]["mutable_config"]
                .as_array()
                .unwrap()
                .contains(&json!("tcp_udp_affinity"))
        );
        assert_eq!(detail["config"].get("tcp_udp_affinity"), Some(&Value::Null));
        for (expected, body) in [
            (
                Some(false),
                json!([{"op":"test","path":path,"value":null},{"op":"replace","path":path,"value":false}]),
            ),
            (None, json!([{"op":"move","from":path,"path":other}])),
            (Some(false), json!([{"op":"copy","from":other,"path":path}])),
            (
                Some(true),
                json!([{"op":"replace","path":path,"value":true}]),
            ),
            (None, json!([{"op":"replace","path":path,"value":null}])),
            (Some(true), json!([{"op":"add","path":path,"value":true}])),
            (None, json!([{"op":"remove","path":path}])),
        ] {
            let revision = detail["config_revision"].as_str().unwrap();
            let op = accepted(
                patch(&fixture, group, revision, &body)
                    .send()
                    .await
                    .unwrap(),
            )
            .await;
            assert_eq!(fixture.terminal(&op).await["status"], "succeeded");
            let doc = fixture
                .request(Method::GET, &format!("{url}/config"))
                .send()
                .await
                .unwrap();
            assert_ne!(doc.headers()["etag"], format!("\"{revision}\""));
            detail = fixture.get(&url).await;
            assert_eq!(detail["config"]["tcp_udp_affinity"], json!(expected));
            let active = fixture.active.load().config.clone();
            assert_eq!(active.groups[i].tcp_udp_affinity, expected.unwrap_or(true));
            assert_eq!(active.groups[i].own.tcp_udp_affinity, expected.is_some());
            let text = std::fs::read_to_string(fixture.path("editable.dae")).unwrap();
            assert_eq!(
                text.lines()
                    .find(|l| l.contains("tcp_udp_affinity"))
                    .map(str::trim),
                expected
                    .map(|v| format!("tcp_udp_affinity: '{v}'"))
                    .as_deref()
            );
        }
    }
    fixture.shutdown().await;
}
