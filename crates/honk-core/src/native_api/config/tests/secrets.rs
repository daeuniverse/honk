//! Source writes refuse the listener-secret values the listing masks, and no others.

use super::*;

const GROUP: &str = "group {\n G {\n  policy: selector\n  final: direct\n }\n}\n";
const CLASH: &str = "clash-listener-token";

/// Declares `secret` as the native API secret and adds a writable group and a created-source include.
fn with_secret(secret: &'static str) -> impl FnOnce(&Path, &mut HashMap<&'static str, String>) {
    move |root, files| {
        std::fs::create_dir_all(root.join("config.d")).unwrap();
        let auth = files.get_mut("auth.dae").unwrap();
        *auth = auth.replace(SECRET, secret);
        let main = files.get_mut("main.dae").unwrap();
        *main = main.replace("'locked.dae'\n", "'locked.dae'\n 'config.d/*.dae'\n");
        files.insert("editable.dae", GROUP.into());
    }
}

async fn fixture_with_secret(secret: &'static str) -> Fixture {
    let mut fixture = Fixture::new_custom(Access::Admin, false, with_secret(secret)).await;
    fixture.bearer = secret;
    fixture
}

fn create(fixture: &Fixture, path: &str, content: &str) -> reqwest::RequestBuilder {
    fixture
        .request(Method::POST, "/api/v1/config/sources")
        .json(&json!({"path":path,"content":content}))
}

async fn patch_group_ops(fixture: &Fixture, group_id: &str, ops: Value) -> reqwest::RequestBuilder {
    let path = format!("/api/v1/groups/{group_id}");
    let revision = fixture.get(&path).await["config_revision"]
        .as_str()
        .unwrap()
        .to_owned();
    fixture
        .request(Method::PATCH, &format!("{path}/config"))
        .header("if-match", format!("\"{revision}\""))
        .header("content-type", "application/json-patch+json")
        .body(ops.to_string())
}

async fn patch_group(fixture: &Fixture) -> reqwest::RequestBuilder {
    let group = &fixture.get("/api/v1/groups").await[0];
    patch_group_ops(
        fixture,
        group["id"].as_str().unwrap(),
        json!([{"op":"replace","path":"/config/interrupt_connections","value":true}]),
    )
    .await
}

async fn succeeds(fixture: &Fixture, request: reqwest::RequestBuilder) {
    let operation = accepted(request.send().await.unwrap()).await;
    assert_eq!(fixture.terminal(&operation).await["status"], "succeeded");
}

async fn refused(fixture: &Fixture, request: reqwest::RequestBuilder) -> Value {
    let before = disk(fixture.directory.path());
    let body = error(
        request.send().await.unwrap(),
        StatusCode::FORBIDDEN,
        "permission_denied",
    )
    .await;
    assert_eq!(disk(fixture.directory.path()), before);
    body
}

async fn refused_secret_content(fixture: &Fixture, request: reqwest::RequestBuilder) -> Value {
    let body = refused(fixture, request).await;
    assert_eq!(
        body["error"]["details"]["reason"],
        "listener_secret_in_content"
    );
    body
}

/// Values shorter than eight bytes are neither masked nor enforced: the listing offers the
/// sources that hold them, and group PATCH, PUT and create write them.
#[tokio::test]
async fn short_listener_secret_is_not_refused_in_written_content() {
    // A substring of `policy: selector`.
    const SHORT: &str = "select";
    let fixture = fixture_with_secret(SHORT).await;
    let config = fixture.get(CONFIG).await;
    assert_eq!(source(&config, GROUP)["writable"], true);
    succeeds(&fixture, patch_group(&fixture).await).await;
    assert_ne!(
        std::fs::read_to_string(fixture.path("editable.dae")).unwrap(),
        GROUP
    );

    let config = fixture.get(CONFIG).await;
    let locked = source(&config, &fixture.originals["locked.dae"]);
    assert_eq!(locked["writable"], true);
    let copied = format!("# {SHORT} copied here\n");
    succeeds(&fixture, fixture.replace(locked, &copied)).await;
    assert_eq!(
        std::fs::read_to_string(fixture.path("locked.dae")).unwrap(),
        copied
    );
    let config = fixture.get(CONFIG).await;
    assert_eq!(source(&config, &copied)["content"], copied);

    succeeds(&fixture, create(&fixture, "config.d/copy.dae", &copied)).await;
    assert_eq!(
        std::fs::read_to_string(fixture.path("config.d/copy.dae")).unwrap(),
        copied
    );

    // The source declaring it still carries a credential.
    let config = fixture.get(CONFIG).await;
    let auth = source(&config, &fixture.originals["auth.dae"]);
    assert_eq!(auth["writable"], false);
    refused(
        &fixture,
        fixture.replace(auth, &fixture.originals["auth.dae"]),
    )
    .await;
    fixture.shutdown().await;
}

#[tokio::test]
async fn eight_byte_listener_secret_is_refused_in_written_content() {
    const EIGHT: &str = "selector";
    let fixture = fixture_with_secret(EIGHT).await;
    let config = fixture.get(CONFIG).await;
    assert_eq!(source(&config, GROUP)["writable"], false);
    let locked = source(&config, &fixture.originals["locked.dae"]);
    let copied = format!("# {EIGHT} copied here\n");
    refused(&fixture, fixture.replace(locked, &copied)).await;
    refused(&fixture, create(&fixture, "config.d/copy.dae", &copied)).await;
    assert_eq!(fixture.reloads.load(Ordering::SeqCst), 0);
    fixture.shutdown().await;
}

/// Effective and overridden native and Clash values, in either spelling the listing masks.
#[tokio::test]
async fn every_masked_listener_secret_is_refused_in_written_content() {
    const QUOTED: &str = "old-\"quoted\"-clash-token";
    let fixture = Fixture::new_custom(Access::Admin, false, |root, files| {
        std::fs::create_dir_all(root.join("config.d")).unwrap();
        let auth = files.get_mut("auth.dae").unwrap();
        *auth = auth.replace(
            &format!("secret: '{SECRET}'"),
            &format!("secret: 'overridden-listener-token'\n secret: '{SECRET}'"),
        );
        auth.push_str(&format!(
            "experimental {{ clash_api {{ secret: '{QUOTED}'\n secret: '{CLASH}' }} }}\n"
        ));
        let main = files.get_mut("main.dae").unwrap();
        *main = main.replace("'locked.dae'\n", "'locked.dae'\n 'config.d/*.dae'\n");
    })
    .await;
    let escaped = serde_json::to_string(QUOTED).unwrap();
    let escaped = &escaped[1..escaped.len() - 1];
    let config = fixture.get(CONFIG).await;
    let locked = source(&config, &fixture.originals["locked.dae"]);
    assert_eq!(locked["writable"], true);
    for value in [SECRET, CLASH, "overridden-listener-token", QUOTED, escaped] {
        let copied = format!("# {value} copied here\n");
        refused(&fixture, fixture.replace(locked, &copied)).await;
        refused(&fixture, create(&fixture, "config.d/copy.dae", &copied)).await;
    }
    assert_eq!(fixture.reloads.load(Ordering::SeqCst), 0);
    fixture.shutdown().await;
}

/// In db mode the stored secret survives only in the db, not in any accepted source text.
#[tokio::test]
async fn stored_listener_secret_is_refused_in_written_content_in_db_mode() {
    let fixture = Fixture::new_db(Access::Admin).await;
    let store = Arc::clone(fixture.database.as_ref().unwrap());
    let config = fixture.get(CONFIG).await;
    let editable = source(&config, &fixture.originals["editable.dae"]);
    let refused = error(
        fixture
            .replace(editable, &format!("# {SECRET}\n"))
            .send()
            .await
            .unwrap(),
        StatusCode::FORBIDDEN,
        "permission_denied",
    )
    .await;
    assert_eq!(
        refused["error"]["details"],
        json!({"reason":"listener_secret_in_content"})
    );
    assert_eq!(store.head().unwrap(), Some(1));
    fixture.shutdown().await;
}

/// One main file that declares the listener secret beside a group, a node and a provider.
async fn single_file_fixture() -> Fixture {
    Fixture::new_custom(Access::Admin, false, |_, files| {
        let auth = files
            .insert("auth.dae", "# Moved into main.\n".into())
            .unwrap();
        let main = files.get_mut("main.dae").unwrap();
        main.push_str(&auth);
        main.push_str("node {\n keep: 'socks5://127.0.0.1:11079'\n}\ngroup {\n gone { filter: name('keep') }\n}\nsubscription {\n feed: 'http://127.0.0.1:9/sub'\n}\n");
    })
    .await
}

/// The id of the item called `name` in the listing at `path`.
async fn item_id(fixture: &Fixture, path: &str, rows: &str, name: &str) -> String {
    let listing = fixture.get(path).await;
    let rows = listing.get(rows).unwrap_or(&listing).as_array().unwrap();
    let row = rows.iter().find(|row| row["name"] == name).unwrap();
    row["id"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn block_edits_keep_the_secret_of_a_single_file_and_a_whole_write_is_refused() {
    let fixture = single_file_fixture().await;
    let resources = fixture.get("/api/v1/capabilities").await["resources"].clone();
    for (resource, capability) in [
        ("nodes", "can_manage"),
        ("providers", "can_manage"),
        ("groups", "can_create"),
        ("groups", "can_delete"),
        ("groups", "config_patch"),
    ] {
        assert_eq!(resources[resource][capability], true, "{capability}");
    }
    assert_eq!(resources["config"]["x-honk"]["create_include_in"], false);
    assert_eq!(resources["x-honk"]["provider_edit"]["available"], true);

    let keep_node_id = item_id(&fixture, NODES, "nodes", "keep").await;
    let group = item_id(&fixture, "/api/v1/groups", "groups", "gone").await;
    ok(fixture
        .request(Method::DELETE, &format!("/api/v1/groups/{group}"))
        .send()
        .await
        .unwrap())
    .await;
    let new_group = created(
        fixture
            .request(Method::POST, "/api/v1/groups")
            .json(&json!({
                "name": "managed",
                "policy": {"kind": "selector", "native": "selector"},
                "member_ids": [keep_node_id],
            }))
            .send()
            .await
            .unwrap(),
        "groups",
    )
    .await;
    let new_group_id = new_group["id"].as_str().unwrap();
    succeeds(
        &fixture,
        patch_group_ops(
            &fixture,
            new_group_id,
            json!([{"op":"replace","path":"/config/interrupt_connections","value":true}]),
        )
        .await,
    )
    .await;
    let node = created(
        create_node(&fixture, "added", LINK).send().await.unwrap(),
        "nodes",
    )
    .await;
    assert_eq!(node["name"], "added");
    ok(fixture
        .request(
            Method::DELETE,
            &format!("{NODES}/{}", node["id"].as_str().unwrap()),
        )
        .send()
        .await
        .unwrap())
    .await;
    let extra_provider = created(
        fixture
            .request(Method::POST, PROVIDERS)
            .json(&json!({"kind":"subscription","name":"extra","url":"http://127.0.0.1:9/extra"}))
            .send()
            .await
            .unwrap(),
        "providers",
    )
    .await;
    ok(fixture
        .request(
            Method::DELETE,
            &format!("{PROVIDERS}/{}", extra_provider["id"].as_str().unwrap()),
        )
        .send()
        .await
        .unwrap())
    .await;
    let provider = item_id(&fixture, PROVIDERS, "providers", "feed").await;
    let edited = fixture
        .request(
            Method::PATCH,
            &format!("/api/v1/x-honk/providers/{provider}"),
        )
        .json(&json!({"name":"renamed"}))
        .send()
        .await
        .unwrap();
    assert_eq!(ok(edited).await["provider"]["name"], "renamed");

    let main = std::fs::read_to_string(fixture.path("main.dae")).unwrap();
    assert!(main.contains(&format!("secret: '{SECRET}'")));
    assert!(!main.contains("gone") && !main.contains("added") && !main.contains("extra"));
    assert!(main.contains("managed") && main.contains("renamed: 'http://127.0.0.1:9/sub'"));
    assert_eq!(
        fixture.get(&format!("/api/v1/groups/{new_group_id}")).await["config"]["interrupt_connections"],
        true
    );

    let config = fixture.get(CONFIG).await;
    assert!(!config.to_string().contains(SECRET));
    let row = source(&config, &main);
    assert_eq!(row["writable"], false);
    assert_eq!(row["read_only_reason"], "listener_secret_source");
    refused(&fixture, fixture.replace(row, &main)).await;
    let masked = row["content"].as_str().unwrap();
    refused(&fixture, fixture.replace(row, masked)).await;
    fixture.shutdown().await;
}

#[tokio::test]
async fn block_edits_cannot_copy_the_secret_of_a_single_file() {
    let fixture = single_file_fixture().await;
    let link = format!("socks5://user:{SECRET}@127.0.0.1:11080");
    refused_secret_content(&fixture, create_node(&fixture, SECRET, LINK)).await;
    refused_secret_content(&fixture, create_node(&fixture, "leak", &link)).await;
    let url = format!("http://127.0.0.1:9/{SECRET}");
    let body = json!({"kind":"subscription","name":"leak","url":url});
    let create = fixture.request(Method::POST, PROVIDERS).json(&body);
    refused_secret_content(&fixture, create).await;
    let provider = item_id(&fixture, PROVIDERS, "providers", "feed").await;
    let path = format!("/api/v1/x-honk/providers/{provider}");
    let edit = fixture
        .request(Method::PATCH, &path)
        .json(&json!({"name":SECRET}));
    refused_secret_content(&fixture, edit).await;

    let keep_node_id = item_id(&fixture, NODES, "nodes", "keep").await;
    for extra in [
        json!({"name": SECRET}),
        json!({"name": "g1", "check_url": format!("http://127.0.0.1:9/{SECRET}")}),
        json!({"name": "g2", "final_outbound": SECRET}),
        json!({"name": "g3", "exit": SECRET}),
    ] {
        let mut body = json!({
            "policy": {"kind": "selector", "native": "selector"},
            "member_ids": [keep_node_id],
        });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        refused_secret_content(
            &fixture,
            fixture.request(Method::POST, "/api/v1/groups").json(&body),
        )
        .await;
    }
    let group = item_id(&fixture, "/api/v1/groups", "groups", "gone").await;
    for (field, value) in [
        ("/config/check_url", format!("http://127.0.0.1:9/{SECRET}")),
        ("/config/final_outbound", SECRET.to_owned()),
        ("/config/exit", SECRET.to_owned()),
    ] {
        refused_secret_content(
            &fixture,
            patch_group_ops(
                &fixture,
                &group,
                json!([{"op":"replace","path":field,"value":value}]),
            )
            .await,
        )
        .await;
    }
    assert_eq!(fixture.reloads.load(Ordering::SeqCst), 0);
    fixture.shutdown().await;
}

#[tokio::test]
async fn block_edits_refuse_net_zero_secret_swaps_moves_and_test_oracles() {
    let fixture = Fixture::new_custom(Access::Admin, false, |_, files| {
        let auth = files
            .insert("auth.dae", "# Moved into main.\n".into())
            .unwrap();
        let main = files.get_mut("main.dae").unwrap();
        main.push_str(&auth);
        main.push_str(&format!(
            "experimental {{ clash_api {{ secret: '12345678' }} }}\nnode {{\n keep: 'socks5://127.0.0.1:11079'\n}}\ngroup {{\n G {{\n  policy: selector\n  final: direct\n  check_url: 'http://old.test/{SECRET}'\n  filter: name('keep')\n }}\n}}\nsubscription {{\n feed: 'http://127.0.0.1:9/sub' {{\n  ua: '{SECRET}-12345678'\n }}\n}}\n"
        ));
    })
    .await;
    let group = item_id(&fixture, "/api/v1/groups", "groups", "G").await;
    for ops in [
        json!([{"op":"replace","path":"/config/check_url","value":format!("http://evil.test/{SECRET}")}]),
        json!([
            {"op":"remove","path":"/config/check_url"},
            {"op":"replace","path":"/config/final_outbound","value":SECRET}
        ]),
        json!([
            {"op":"remove","path":"/config/check_url"},
            {"op":"replace","path":"/config/exit","value":SECRET}
        ]),
        json!([{"op":"move","from":"/config/check_url","path":"/config/final_outbound"}]),
        json!([{"op":"copy","from":"/config/check_url","path":"/config/final_outbound"}]),
        json!([{"op":"test","path":"/config/check_url","value":"http://old.test/wrong-guess"}]),
        json!([{"op":"test","path":"/config/check_url","value":format!("http://old.test/{SECRET}")}]),
        json!([{"op":"test","path":"/config/final_outbound","value":SECRET}]),
    ] {
        refused_secret_content(&fixture, patch_group_ops(&fixture, &group, ops).await).await;
    }

    let provider = item_id(&fixture, PROVIDERS, "providers", "feed").await;
    let provider_path = format!("/api/v1/x-honk/providers/{provider}");
    for body in [
        json!({"user_agent": null, "name": SECRET}),
        json!({"user_agent": format!("exfil-{SECRET}")}),
        json!({"user_agent": null, "update_interval": 12345678}),
    ] {
        refused_secret_content(
            &fixture,
            fixture.request(Method::PATCH, &provider_path).json(&body),
        )
        .await;
    }
    assert_eq!(fixture.reloads.load(Ordering::SeqCst), 0);

    // Non-secret test ops in the same group still work normally.
    succeeds(
        &fixture,
        patch_group_ops(
            &fixture,
            &group,
            json!([
                {"op":"test","path":"/config/final_outbound","value":"direct"},
                {"op":"replace","path":"/config/interrupt_connections","value":true}
            ]),
        )
        .await,
    )
    .await;
    fixture.shutdown().await;
}

#[tokio::test]
async fn guarded_delete_refusal_answers_403_while_unsafe_path_stays_503() {
    let fixture = Fixture::new_custom(Access::Admin, false, |_, files| {
        files.get_mut("auth.dae").unwrap().push_str(
            "experimental { clash_api {\n secret: 'node {  }'\n secret: 'subscription {  }'\n} }\n",
        );
        files.get_mut("main.dae").unwrap().push_str(
            "node { victim: 'socks5://127.0.0.1:11079' }\nsubscription { feed: 'http://127.0.0.1:9/sub' }\nnode {\n safe: 'socks5://127.0.0.1:11080'\n}\nsubscription {\n safe_feed: 'http://127.0.0.1:9/safe'\n}\n",
        );
    })
    .await;
    let victim = item_id(&fixture, NODES, "nodes", "victim").await;
    let feed = item_id(&fixture, PROVIDERS, "providers", "feed").await;
    for path in [format!("{NODES}/{victim}"), format!("{PROVIDERS}/{feed}")] {
        let body = refused_secret_content(&fixture, fixture.request(Method::DELETE, &path)).await;
        assert_eq!(
            body["error"]["details"],
            json!({
                "reason": "listener_secret_in_content",
                "stage": "admission",
                "written": false,
                "committed": false,
            })
        );
    }

    let safe_node = item_id(&fixture, NODES, "nodes", "safe").await;
    let safe_feed = item_id(&fixture, PROVIDERS, "providers", "safe_feed").await;
    let saved = fixture.path("main.saved.dae");
    std::fs::rename(fixture.path("main.dae"), &saved).unwrap();
    std::os::unix::fs::symlink(&saved, fixture.path("main.dae")).unwrap();
    for path in [
        format!("{NODES}/{safe_node}"),
        format!("{PROVIDERS}/{safe_feed}"),
    ] {
        let failure = error(
            fixture.request(Method::DELETE, &path).send().await.unwrap(),
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
        )
        .await;
        assert_eq!(
            failure["error"]["details"],
            json!({
                "reason": "unsafe_path",
                "stage": "write",
                "written": false,
                "committed": false,
            })
        );
    }
    std::fs::remove_file(fixture.path("main.dae")).unwrap();
    std::fs::rename(saved, fixture.path("main.dae")).unwrap();
    assert_eq!(fixture.reloads.load(Ordering::SeqCst), 0);
    fixture.shutdown().await;
}

fn put_section(
    fixture: &Fixture,
    source: &Value,
    section: &str,
    content: &str,
) -> reqwest::RequestBuilder {
    let id = source["id"].as_str().unwrap();
    let path = format!("/api/v1/x-honk/config/sources/{id}/sections/{section}");
    fixture
        .request(Method::PUT, &path)
        .header("if-match", etag(source))
        .json(&json!({"content":content}))
}

#[tokio::test]
async fn section_edit_changes_only_its_section_of_a_single_file_with_a_secret() {
    const EDITED: &str = "routing {\n domain(full:edited.test) -> block\n fallback: direct\n}";
    let fixture = single_file_fixture().await;
    let capabilities = fixture.get("/api/v1/capabilities").await;
    assert_eq!(
        capabilities["resources"]["config"]["x-honk"]["section_edit"],
        json!(["routing", "dns"])
    );
    let main = &fixture.originals["main.dae"];
    let expected = main.replace("routing {\n fallback: direct\n}", EDITED);
    assert_ne!(&expected, main);
    let config = fixture.get(CONFIG).await;
    succeeds(
        &fixture,
        put_section(&fixture, source(&config, main), "routing", EDITED),
    )
    .await;
    assert_eq!(
        std::fs::read_to_string(fixture.path("main.dae")).unwrap(),
        expected
    );

    let config = fixture.get(CONFIG).await;
    let body = refused(
        &fixture,
        fixture.replace(source(&config, &expected), &expected),
    )
    .await;
    assert_eq!(body["error"]["details"]["reason"], "listener_secret_source");
    fixture.shutdown().await;
}

#[tokio::test]
async fn section_edit_is_refused_before_any_write() {
    let fixture = Fixture::new_custom(Access::Admin, false, |_, files| {
        let auth = files
            .insert("auth.dae", "# Moved into main.\n".into())
            .unwrap();
        let main = files.get_mut("main.dae").unwrap();
        *main = main.replace(
            "routing {\n",
            &format!("routing {{\n # {SECRET} copied here\n"),
        );
        main.push_str(&auth);
    })
    .await;
    let before = disk(fixture.directory.path());
    let config = fixture.get(CONFIG).await;
    let main = source(&config, &fixture.originals["main.dae"]);
    for content in [
        "",
        "routing {}",
        "dns {}\ndns {}",
        "dns {}\nrouting { fallback: block }",
        "include { 'editable.dae' }\ndns {}",
        "dns {}\nunknown {}",
        "dns {}\n}",
        "dns {} # outside",
    ] {
        let request = put_section(&fixture, main, "dns", content);
        error(
            request.send().await.unwrap(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_value",
        )
        .await;
    }
    let leak = format!("dns {{\n # {SECRET}\n}}");
    refused_secret_content(&fixture, put_section(&fixture, main, "dns", &leak)).await;
    let routing = "routing {\n fallback: direct\n}";
    refused_secret_content(&fixture, put_section(&fixture, main, "routing", routing)).await;
    let mut stale = main.clone();
    stale["content_sha256"] = json!(sha256("stale"));
    error(
        put_section(&fixture, &stale, "dns", "dns {}")
            .send()
            .await
            .unwrap(),
        StatusCode::PRECONDITION_FAILED,
        "stale_revision",
    )
    .await;
    error(
        put_section(&fixture, main, "experimental", "experimental {}")
            .send()
            .await
            .unwrap(),
        StatusCode::NOT_FOUND,
        "resource_not_found",
    )
    .await;
    assert_eq!(disk(fixture.directory.path()), before);
    assert_eq!(fixture.reloads.load(Ordering::SeqCst), 0);
    fixture.shutdown().await;
}

#[tokio::test]
async fn section_edit_appends_a_missing_section_and_refuses_a_duplicate_in_db_mode() {
    const ADDED: &str = "routing {\n domain(full:added.test) -> block\n}";
    let fixture = Fixture::new_db_custom(Access::Admin, |_, files| {
        files.insert(
            "locked.dae",
            "routing {\n domain(full:a.test) -> block\n}\nrouting {\n domain(full:b.test) -> block\n}\n"
                .into(),
        );
    })
    .await;
    let store = Arc::clone(fixture.database.as_ref().unwrap());
    let config = fixture.get(CONFIG).await;
    let twice = source(&config, &fixture.originals["locked.dae"]);
    error(
        put_section(&fixture, twice, "routing", ADDED)
            .send()
            .await
            .unwrap(),
        StatusCode::CONFLICT,
        "state_conflict",
    )
    .await;
    assert_eq!(store.head().unwrap(), Some(1));

    let editable = &fixture.originals["editable.dae"];
    succeeds(
        &fixture,
        put_section(&fixture, source(&config, editable), "routing", ADDED),
    )
    .await;
    let expected = format!("{editable}{ADDED}\n");
    let config = fixture.get(CONFIG).await;
    assert_eq!(source(&config, &expected)["content"], expected);
    fixture.shutdown().await;
}
