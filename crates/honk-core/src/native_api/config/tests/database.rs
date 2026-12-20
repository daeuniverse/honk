//! `--store db`: writes are recorded as revisions and never need the imported tree.

use super::*;

const EXPORT: &str = "/api/v1/x-honk/config/export";
const IMPORT: &str = "/api/v1/x-honk/config/import";
const REVISIONS: &str = "/api/v1/x-honk/config/revisions";

fn main_edit(fixture: &Fixture) -> String {
    fixture.originals["main.dae"].replace("fallback: direct", "fallback: block")
}

async fn import_request(fixture: &Fixture, key: &str, replace: bool) -> Response {
    fixture
        .request(Method::POST, IMPORT)
        .header("idempotency-key", key)
        .json(&json!({"replace":replace}))
        .send()
        .await
        .unwrap()
}

async fn operation(fixture: &Fixture, path: &str, key: &str, body: Value) -> Value {
    let response = fixture
        .request(Method::POST, path)
        .header("idempotency-key", key)
        .json(&body)
        .send()
        .await
        .unwrap();
    let operation = accepted(response).await;
    fixture.terminal(&operation).await
}

async fn download_export(request: reqwest::RequestBuilder, filename: &str) -> (String, String) {
    let response = request.send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    headers(&response);
    assert_eq!(
        response.headers()["content-type"],
        "text/plain; charset=utf-8"
    );
    assert_eq!(
        response.headers()["content-disposition"],
        format!("attachment; filename=\"{filename}\"")
    );
    let etag = response.headers()["etag"].to_str().unwrap().to_owned();
    let bytes = response.bytes().await.unwrap();
    assert_eq!(
        etag,
        format!("\"{}\"", crate::configuration::digest(&bytes))
    );
    (String::from_utf8(bytes.into()).unwrap(), etag)
}

/// `(number, parent, principal, origin)` of every revision, oldest first.
fn revisions(fixture: &Fixture) -> Vec<(i64, Option<i64>, String, String)> {
    let path = fixture.path("state/state/honk.db");
    let connection =
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let mut statement = connection
        .prepare("SELECT number, parent, principal, origin FROM revision ORDER BY number")
        .unwrap();
    statement
        .query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

#[tokio::test]
async fn main_source_write_records_a_revision_after_the_tree_is_deleted() {
    let fixture = Fixture::new_db(Access::Admin).await;
    let store = Arc::clone(fixture.database.as_ref().unwrap());
    let parsed = Config::from_dae_file_with_sources(
        &fixture.path("etc/main.dae"),
        &HashMap::new(),
        SourceLimits::default(),
        &mut Vec::new(),
    )
    .unwrap()
    .config;
    std::fs::remove_dir_all(fixture.path("etc")).unwrap();
    assert_eq!(
        store.head().unwrap(),
        Some(1),
        "startup import records revision 1"
    );
    let stored = store.load(&HashMap::new(), &mut Vec::new()).unwrap();
    assert_eq!(stored.config, parsed);

    let before = fixture.get(CONFIG).await;
    let main = source(&before, &fixture.originals["main.dae"]);
    let candidate = main_edit(&fixture);
    let operation = accepted(fixture.replace(main, &candidate).send().await.unwrap()).await;
    let terminal = fixture.terminal(&operation).await;
    assert_eq!(terminal["status"], "succeeded", "{terminal}");
    assert_eq!(store.head().unwrap(), Some(2));
    assert_eq!(
        revisions(&fixture),
        [
            (1, None, "startup".into(), "import".into()),
            (2, Some(1), "control".into(), "write".into()),
        ]
    );
    let after = fixture.get(CONFIG).await;
    assert_eq!(source(&after, &candidate)["id"], main["id"]);
    assert!(!fixture.path("etc").exists());
    fixture.shutdown().await;
}

#[tokio::test]
async fn rejected_reload_leaves_the_db_head_alone() {
    let fixture = Fixture::new_db(Access::Admin).await;
    let store = Arc::clone(fixture.database.as_ref().unwrap());
    fixture
        .reject_reloads
        .store(ReloadBehavior::Reject as u8, Ordering::SeqCst);
    let before = fixture.get(CONFIG).await;
    let main = source(&before, &fixture.originals["main.dae"]);
    assert_eq!(main["writable"], true);
    let candidate = main_edit(&fixture);
    let operation = accepted(fixture.replace(main, &candidate).send().await.unwrap()).await;
    let terminal = fixture.terminal(&operation).await;
    assert_eq!(terminal["status"], "failed", "{terminal}");
    assert_eq!(terminal["error"]["code"], "reload_rejected");
    assert_eq!(terminal["error"]["details"]["written"], false);
    assert_eq!(store.head().unwrap(), Some(1));
    assert_eq!(revisions(&fixture).len(), 1);
    let after = fixture.get(CONFIG).await;
    assert_eq!(after["revision"], before["revision"]);
    assert_eq!(after["x-honk"]["store"]["recorded"], true);
    fixture.shutdown().await;
}

#[tokio::test]
async fn restart_only_changes_are_refused_before_recording() {
    let fixture = Fixture::new_db(Access::Admin).await;
    let store = Arc::clone(fixture.database.as_ref().unwrap());
    let before = fixture.get(CONFIG).await;
    let main = source(&before, &fixture.originals["main.dae"]);
    let candidate =
        fixture.originals["main.dae"].replace("dial_mode: ip", "dial_mode: ip\n log_level: debug");
    let failure = error(
        fixture.replace(main, &candidate).send().await.unwrap(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "unsupported_value",
    )
    .await;
    let rows = failure["error"]["details"]["diagnostics"]
        .as_array()
        .unwrap();
    assert!(rows.iter().any(|row| row["code"] == "restart-required"
        && row["level"] == "error"
        && row["source_id"] == main["id"]
        && row["message"] == "Changing global.log_level requires restarting honk"));

    std::fs::write(fixture.path("etc/main.dae"), &candidate).unwrap();
    let failure = error(
        import_request(&fixture, "restart", true).await,
        StatusCode::UNPROCESSABLE_ENTITY,
        "unsupported_value",
    )
    .await;
    assert!(
        failure["error"]["details"]["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["code"] == "restart-required")
    );
    assert_eq!(store.head().unwrap(), Some(1));
    assert_eq!(revisions(&fixture).len(), 1);
    assert_eq!(fixture.get(CONFIG).await["revision"], before["revision"]);
    assert_eq!(fixture.reloads.load(Ordering::SeqCst), 0);
    fixture.shutdown().await;
}

#[tokio::test]
async fn listener_settings_data_dir_and_secrets_stay_read_only() {
    let fixture = Fixture::new_db(Access::Admin).await;
    let store = Arc::clone(fixture.database.as_ref().unwrap());
    let config = fixture.get(CONFIG).await;
    let main = source(&config, &fixture.originals["main.dae"]);
    let auth = config["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|source| source["path"] == "auth.dae")
        .unwrap();
    let stored_auth = store
        .load(&HashMap::new(), &mut Vec::new())
        .unwrap()
        .sources
        .into_iter()
        .find(|source| source.path.ends_with("auth.dae"))
        .unwrap()
        .content;
    assert!(!stored_auth.contains(SECRET));
    let moved = fixture.originals["main.dae"].replace("/state'", "/moved'");
    assert_ne!(moved, fixture.originals["main.dae"]);
    for (target, content) in [
        (main, moved),
        (
            auth,
            stored_auth.replace("enabled: true", "enabled: true\n record_logs: false"),
        ),
        (
            auth,
            stored_auth.replace("enabled: true", "enabled: true\n secret: 'another-token'"),
        ),
    ] {
        let response = fixture.replace(target, &content).send().await.unwrap();
        error(response, StatusCode::FORBIDDEN, "permission_denied").await;
    }
    assert_eq!(store.head().unwrap(), Some(1));
    assert_eq!(fixture.reloads.load(Ordering::SeqCst), 0);
    fixture.shutdown().await;
}

#[tokio::test]
async fn import_from_another_entry_than_the_recorded_tree_is_refused() {
    let fixture = Fixture::new_db_custom(Access::Admin, |root, files| {
        let old = root.join("old");
        std::fs::create_dir_all(&old).unwrap();
        for (name, text) in files.iter() {
            let path = old.join(name);
            std::fs::write(&path, text).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o640)).unwrap();
        }
        let state = root.join("state");
        std::fs::create_dir_all(&state).unwrap();
        let entry = old.join("main.dae").canonicalize().unwrap();
        DatabaseStartup::open(&entry, &state, &mut Vec::new())
            .unwrap()
            .record()
            .unwrap();
    })
    .await;
    let refused = error(
        import_request(&fixture, "moved", true).await,
        StatusCode::FORBIDDEN,
        "permission_denied",
    )
    .await;
    assert_eq!(
        refused["error"]["details"],
        json!({"reason":"import_entry_changed"})
    );
    fixture.shutdown().await;
}

#[tokio::test]
async fn file_mode_has_export_but_no_import_or_revisions() {
    let fixture = Fixture::new(Access::Admin, false).await;
    for request in [
        fixture
            .request(Method::POST, IMPORT)
            .header("idempotency-key", "import")
            .json(&json!({"replace":true})),
        fixture.request(Method::GET, REVISIONS),
        fixture.request(Method::POST, &format!("{REVISIONS}/1/activate")),
    ] {
        error(
            request.send().await.unwrap(),
            StatusCode::NOT_FOUND,
            "capability_not_supported",
        )
        .await;
    }
    let (body, _) = download_export(fixture.request(Method::GET, EXPORT), "honk.dae").await;
    assert!(body.starts_with("# listener secrets omitted\n"));
    assert!(!body.contains(SECRET));
    let config = fixture.get(CONFIG).await;
    assert_eq!(config["x-honk"]["store"]["kind"], "file");
    assert!(config["sources"][0]["absolute_path"].is_string());
    let capabilities = fixture.get("/api/v1/capabilities").await;
    assert_eq!(
        capabilities["resources"]["config"]["x-honk"]["store"],
        "file"
    );
    assert_eq!(
        capabilities["resources"]["x-honk"]["config_import"]["available"],
        false
    );
    fixture.shutdown().await;
}

#[tokio::test]
async fn archive_restores_effective_secrets_and_portable_matches_default() {
    const OLD: &str = "superseded-fixture-listener";
    const NODE: &str = "socks5://user:ordinary-node-password@127.0.0.1:1080";
    for db in [false, true] {
        let setup = |_: &Path, files: &mut HashMap<&'static str, String>| {
            let auth = files.get_mut("auth.dae").unwrap();
            *auth = auth.replace(
                &format!("secret: '{SECRET}'"),
                &format!("secret: '{OLD}'\n secret: '{SECRET}'"),
            );
            auth.push_str(&format!(
                "experimental {{ clash_api {{ secret: '{CLASH}' }} }}\n"
            ));
            let included = files.get_mut("editable.dae").unwrap();
            included.push_str(&format!("node {{ sample: '{NODE}' }}\n"));
            if !db {
                included.push_str(&format!("# previous {OLD}\n"));
            }
        };
        let fixture = if db {
            Fixture::new_db_custom(Access::Admin, setup).await
        } else {
            Fixture::new_custom(Access::Metadata, false, setup).await
        };
        let (filename, included) = if db {
            ("honk-r1.dae", "etc/editable.dae")
        } else {
            ("honk.dae", "editable.dae")
        };
        std::fs::write(fixture.path(included), "# unaccepted external edit\n").unwrap();
        let get = |suffix: &str| fixture.request(Method::GET, &format!("{EXPORT}{suffix}"));
        let (portable, portable_tag) = download_export(get("?kind=portable"), filename).await;
        let (default, default_tag) = download_export(get(""), filename).await;
        assert!(default == portable);
        assert_eq!(default_tag, portable_tag);
        assert!(portable.starts_with("# listener secrets omitted\n") && portable.contains(NODE));
        assert!(
            [SECRET, CLASH, OLD]
                .iter()
                .all(|secret| !portable.contains(secret))
        );
        if !db {
            assert!(portable.contains("# previous <redacted>"));
        }

        let held = if db {
            Some(hold_database(&fixture).await)
        } else {
            None
        };
        let (archive, archive_tag) = download_export(get("?kind=archive"), filename).await;
        if let Some((release, thread)) = held {
            release.send(()).unwrap();
            assert!(thread.join().unwrap());
        }
        assert_ne!(archive_tag, portable_tag);
        assert!(!archive.starts_with("# listener secrets omitted\n"));
        assert!(!archive.contains("include {") && !archive.contains("unaccepted external edit"));
        assert_eq!(archive.contains(OLD), !db);
        if !db {
            assert!(archive.contains(&format!("# previous {OLD}")));
        }
        let restored = honk_config::parser::parse_dae_config(&archive).unwrap();
        assert!(restored.experimental.native_api.secret == SECRET);
        assert!(restored.experimental.clash_api.secret == CLASH);
        assert_eq!(
            restored.nodes[0].id,
            honk_config::node::Node::from_share_link(NODE).unwrap().id
        );
        for query in [
            "?kind=",
            "?kind=full",
            "?kind=archive&kind=portable",
            "?extra=1",
        ] {
            error(
                get(query).send().await.unwrap(),
                StatusCode::BAD_REQUEST,
                "invalid_request",
            )
            .await;
        }
        let unsigned = fixture
            .client
            .get(format!("http://{}{EXPORT}?kind=archive", fixture.addr));
        error(
            unsigned.send().await.unwrap(),
            StatusCode::UNAUTHORIZED,
            "authentication_required",
        )
        .await;
        fixture.shutdown().await;
    }

    let fixture = Fixture::new(Access::Anonymous, false).await;
    let get = |suffix: &str| fixture.request(Method::GET, &format!("{EXPORT}{suffix}"));
    let archive = download_export(get("?kind=archive"), "honk.dae").await;
    assert!(archive == download_export(get(""), "honk.dae").await);
    assert!(!archive.0.contains("secret:"));
    let restored = honk_config::parser::parse_dae_config(&archive.0).unwrap();
    assert!(
        restored.experimental.native_api.secret.is_empty()
            && restored.experimental.clash_api.secret.is_empty()
    );
    fixture.shutdown().await;
}

#[tokio::test]
async fn archive_requires_credentials_for_effective_and_shadowed_listener_secrets() {
    let path = format!("{EXPORT}?kind=archive");
    for fields in ["secret: 'active-key'", "secret: 'old-key'\n secret: ''"] {
        let fixture = Fixture::new_custom(Access::Anonymous, false, |_, files| {
            files.get_mut("auth.dae").unwrap().push_str(&format!(
                "experimental {{ clash_api {{\n {fields}\n }} }}\n"
            ));
        })
        .await;
        let refused = error(
            fixture.request(Method::GET, &path).send().await.unwrap(),
            StatusCode::FORBIDDEN,
            "permission_denied",
        )
        .await;
        assert!(
            !refused.to_string().contains("old-key") && !refused.to_string().contains("active-key")
        );
        fixture.shutdown().await;
    }

    for clash in [None, Some(CLASH)] {
        let fixture = Fixture::new_db_custom(Access::Anonymous, |_, files| {
            let auth = files.get_mut("auth.dae").unwrap();
            *auth = auth.replace(
                "allow_anonymous_loopback: true",
                "password_auth: true\n config_write: true",
            );
            if let Some(key) = clash {
                auth.push_str(&format!(
                    "experimental {{ clash_api {{ secret: '{key}' }} }}\n"
                ));
            }
        })
        .await;
        let setup = fixture
            .request(Method::POST, "/api/v1/auth/setup")
            .timeout(Duration::from_secs(30))
            .json(&json!({"username":"archive-admin","password":"archive-fixture-password"}))
            .send()
            .await
            .unwrap();
        assert_eq!(setup.status(), StatusCode::CREATED);
        let session: Value = setup.json().await.unwrap();
        let get = |path: &str| {
            fixture
                .request(Method::GET, path)
                .bearer_auth(session["token"].as_str().unwrap())
        };
        let (archive, tag) = download_export(get(&path), "honk-r1.dae").await;
        let restored = honk_config::parser::parse_dae_config(&archive).unwrap();
        assert!(
            restored.experimental.native_api.password_auth
                && restored.experimental.native_api.secret.is_empty()
        );
        assert!(restored.experimental.clash_api.secret == clash.unwrap_or_default());
        if clash.is_none() {
            assert!(!archive.contains("secret:"));
            let default = download_export(get(EXPORT), "honk-r1.dae").await;
            assert!(default == (archive, tag));
        }
        fixture.shutdown().await;
    }
}

#[tokio::test]
async fn revision_rename_and_content_preserve_head_and_secrets() {
    let path = format!("{REVISIONS}/1");
    let mut fixture = Fixture::new_db(Access::Admin).await;
    let store = fixture.database.as_ref().unwrap();
    let config = fixture.get(CONFIG).await;
    let original = &fixture.originals["main.dae"];
    let changed = format!("{original}# second revision\n");
    let operation = accepted(
        fixture
            .replace(source(&config, original), &changed)
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(fixture.terminal(&operation).await["status"], "succeeded");
    let head = store.cached_head();
    assert_eq!(head, Some((2, Some(1))));
    let before = fixture.get(&path).await;
    assert_eq!(before.get("name"), Some(&Value::Null));
    let files = before["files"].as_array().unwrap();
    assert_eq!(files[0]["content"], *original);
    assert_eq!(files[0]["parent"], Value::Null);
    let auth = files
        .iter()
        .find(|file| file["path"] == "auth.dae")
        .unwrap();
    assert_eq!(auth["parent"], 0);
    assert!(!auth["content"].as_str().unwrap().contains("secret:"));
    assert!(!before.to_string().contains(SECRET));
    for file in files {
        assert_eq!(file["sha256"], sha256(file["content"].as_str().unwrap()));
    }

    let patch = |body: Value| fixture.request(Method::PATCH, &path).json(&body).send();
    let name = "名".repeat(128);
    let renamed = ok(patch(json!({"name": name})).await.unwrap()).await;
    assert_eq!(renamed["name"], name);
    let list = fixture.get(REVISIONS).await;
    assert_eq!(list["active"], 2);
    assert_eq!(list["revisions"][1], renamed);
    assert!(renamed["bytes"].is_number() && renamed.get("files").is_none());
    assert!(!list.to_string().contains("\"content\""));
    let mut expected = before.clone();
    expected["name"] = json!(name);
    assert_eq!(fixture.get(&path).await, expected);
    for invalid in ["".to_owned(), "\n".into(), "名".repeat(129)] {
        error(
            patch(json!({"name":invalid})).await.unwrap(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_value",
        )
        .await;
    }
    for invalid in [json!({}), json!({"name":null,"extra":1})] {
        error(
            patch(invalid).await.unwrap(),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        )
        .await;
    }
    error(
        patch(json!({"name":format!("abc{SECRET}")})).await.unwrap(),
        StatusCode::FORBIDDEN,
        "permission_denied",
    )
    .await;
    assert_eq!(fixture.get(&path).await, expected);
    assert_eq!(
        ok(patch(json!({"name":null})).await.unwrap()).await["name"],
        Value::Null
    );
    assert_eq!(fixture.get(&path).await, before);
    assert_eq!(store.cached_head(), head);
    store
        .state()
        .strict()
        .execute("DELETE FROM revision WHERE number=1", [])
        .unwrap();
    error(
        fixture.request(Method::GET, &path).send().await.unwrap(),
        StatusCode::NOT_FOUND,
        "resource_not_found",
    )
    .await;
    error(
        patch(json!({"name":"gone"})).await.unwrap(),
        StatusCode::NOT_FOUND,
        "resource_not_found",
    )
    .await;
    fixture.coordinator.take().unwrap().shutdown().await;
    let current = format!("{REVISIONS}/2");
    let refused = error(
        fixture
            .request(Method::PATCH, &current)
            .json(&json!({"name":"denied"}))
            .send()
            .await
            .unwrap(),
        StatusCode::FORBIDDEN,
        "permission_denied",
    )
    .await;
    assert_eq!(
        refused["error"]["details"]["reason"],
        "configuration_unavailable"
    );
    assert_eq!(fixture.get(&current).await["name"], Value::Null);
    fixture.shutdown().await;
    let file = Fixture::new(Access::Admin, false).await;
    for request in [
        file.request(Method::GET, &path),
        file.request(Method::PATCH, &path)
            .json(&json!({"name":null})),
    ] {
        error(
            request.send().await.unwrap(),
            StatusCode::NOT_FOUND,
            "capability_not_supported",
        )
        .await;
    }
    file.shutdown().await;
}

#[tokio::test]
async fn usage_is_available_with_the_standalone_state_db_and_cache_disabled() {
    let fixture = Fixture::new_with_state(Access::Admin, |root, files| {
        std::fs::create_dir(root.join("state")).unwrap();
        files
            .get_mut("main.dae")
            .unwrap()
            .push_str("experimental { cache_file { enabled: false } }\n");
    })
    .await;
    let state = fixture.state.upgrade().unwrap();
    state
        .stats
        .record_bytes("direct", crate::stats::OutboundKind::Node, 123, 456);
    state.sample_usage_now().await.unwrap();
    let path = "/api/v1/x-honk/runtime/usage?granularity=hour";
    let totals = |result: &Value| {
        result["buckets"]
            .as_array()
            .unwrap()
            .iter()
            .fold((0, 0), |(up, down), row| {
                (
                    up + row["upload_bytes"]
                        .as_str()
                        .unwrap()
                        .parse::<u64>()
                        .unwrap(),
                    down + row["download_bytes"]
                        .as_str()
                        .unwrap()
                        .parse::<u64>()
                        .unwrap(),
                )
            })
    };
    assert_eq!(totals(&fixture.get(path).await), (123, 456));
    state.flush_usage().await.unwrap();
    assert_eq!(totals(&fixture.get(path).await), (123, 456));
    drop(state);
    fixture.shutdown().await;
}

#[tokio::test]
async fn import_preserves_subscription_declarations() {
    let fixture = Fixture::new_db(Access::Admin).await;
    let edited = format!(
        "{}\nsubscription {{ feed: 'http://127.0.0.1:9/feed' }}\n",
        fixture.originals["main.dae"]
    );
    std::fs::write(fixture.path("etc/main.dae"), &edited).unwrap();
    let terminal = operation(
        &fixture,
        IMPORT,
        "subscription-import",
        json!({"replace":true}),
    )
    .await;
    assert_eq!(terminal["status"], "succeeded", "{terminal}");
    assert_eq!(fixture.database.as_ref().unwrap().head().unwrap(), Some(2));
    source(&fixture.get(CONFIG).await, &edited);
    fixture.shutdown().await;
}

#[tokio::test]
async fn import_export_and_activate_record_revisions() {
    let fixture = Fixture::new_db(Access::Admin).await;
    let store = Arc::clone(fixture.database.as_ref().unwrap());
    let config = fixture.get(CONFIG).await;
    assert_eq!(
        config["x-honk"]["store"],
        json!({"kind":"db","revision":1,"parent":null,"recorded":true})
    );
    assert!(
        config["sources"]
            .as_array()
            .unwrap()
            .iter()
            .all(|source| source.get("absolute_path").is_none())
    );
    let main = fixture
        .get(&format!(
            "{CONFIG}/sources/{}",
            config["sources"][0]["id"].as_str().unwrap()
        ))
        .await;
    assert!(main.get("absolute_path").is_none());
    let capabilities = fixture.get("/api/v1/capabilities").await;
    assert_eq!(capabilities["resources"]["config"]["x-honk"]["store"], "db");
    assert_eq!(
        capabilities["resources"]["x-honk"]["config_revisions"],
        json!({"available":true,"can_activate":true,"max_revisions":50})
    );

    error(
        import_request(&fixture, "first", false).await,
        StatusCode::CONFLICT,
        "state_conflict",
    )
    .await;

    let edited = main_edit(&fixture);
    std::fs::write(fixture.path("etc/main.dae"), &edited).unwrap();
    let terminal = operation(&fixture, IMPORT, "replace", json!({"replace":true})).await;
    assert_eq!(terminal["status"], "succeeded", "{terminal}");
    assert_eq!(store.head().unwrap(), Some(2));
    let config = fixture.get(CONFIG).await;
    source(&config, &edited);
    assert_eq!(
        fixture.get("/api/v1/rules").await["fallback"]["source"]["content_sha256"],
        sha256(&edited)
    );

    let (body, _) = download_export(fixture.request(Method::GET, EXPORT), "honk-r2.dae").await;
    assert!(body.starts_with("# listener secrets omitted\n"));
    assert!(!body.contains(SECRET) && !body.contains("include {"));
    let stored = store.load(&HashMap::new(), &mut Vec::new()).unwrap();
    let documents: Vec<_> = stored
        .sources
        .iter()
        .map(|source| (source.path.clone(), source.content.clone()))
        .collect();
    let expected = honk_config::parser::parse_dae_sources(
        &documents,
        SourceLimits::default(),
        &mut Vec::new(),
    )
    .unwrap()
    .config;
    assert_eq!(
        honk_config::parser::parse_dae_config(&body).unwrap(),
        expected
    );
    let (archive, _) = download_export(
        fixture.request(Method::GET, &format!("{EXPORT}?kind=archive")),
        "honk-r2.dae",
    )
    .await;
    let archived = honk_config::parser::parse_dae_config(&archive).unwrap();
    assert!(archived == stored.config);

    let terminal = operation(
        &fixture,
        &format!("{REVISIONS}/1/activate"),
        "rollback",
        json!({}),
    )
    .await;
    assert_eq!(terminal["status"], "succeeded", "{terminal}");
    assert_eq!(store.head().unwrap(), Some(3));
    let config = fixture.get(CONFIG).await;
    source(&config, &fixture.originals["main.dae"]);
    let response = fixture
        .request(Method::POST, &format!("{REVISIONS}/9/activate"))
        .send()
        .await
        .unwrap();
    error(response, StatusCode::NOT_FOUND, "resource_not_found").await;

    let list = fixture.get(REVISIONS).await;
    let detail = fixture.get(&format!("{REVISIONS}/3")).await;
    assert_eq!(detail["parent"], 2);
    assert_eq!(detail["restored_from"], 1);
    assert_eq!(list["revisions"][0]["restored_from"], 1);
    assert_eq!(
        fixture.get("/api/v1/rules").await["fallback"]["source"]["content_sha256"],
        main["content_sha256"]
    );
    assert_eq!(
        list["revisions"][1].get("restored_from"),
        Some(&Value::Null)
    );
    let renamed = ok(fixture
        .request(Method::PATCH, &format!("{REVISIONS}/3"))
        .json(&json!({"name":"restored"}))
        .send()
        .await
        .unwrap())
    .await;
    assert_eq!(renamed["parent"], 2);
    assert_eq!(renamed["restored_from"], 1);
    let noop = operation(
        &fixture,
        &format!("{REVISIONS}/3/activate"),
        "same-head",
        json!({}),
    )
    .await;
    assert_eq!(noop["status"], "succeeded");
    let after = fixture.get(REVISIONS).await;
    assert_eq!(after["active"], 3);
    assert_eq!(after["revisions"].as_array().unwrap().len(), 3);
    assert_eq!(list["active"], 3);
    assert_eq!(list["max_revisions"], 50);
    let rows: Vec<_> = list["revisions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row["revision"].as_i64().unwrap(),
                row["parent"].as_i64(),
                row["origin"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            (3, Some(2), "activate".to_owned()),
            (2, Some(1), "import".to_owned()),
            (1, None, "import".to_owned()),
        ]
    );
    assert!(list["revisions"][0]["sources"][0]["path"] == "main.dae");
    assert!(!list.to_string().contains("origin_sha256") && !list.to_string().contains("content\""));
    fixture.shutdown().await;
}

async fn hold_database(
    fixture: &Fixture,
) -> (std::sync::mpsc::Sender<()>, std::thread::JoinHandle<bool>) {
    let state = fixture.database.as_ref().unwrap().state();
    let (entered, wait) = oneshot::channel();
    let (release, resume) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        let _connection = state.strict();
        entered.send(()).unwrap();
        resume.recv_timeout(WAIT).is_ok()
    });
    timeout(WAIT, wait).await.unwrap().unwrap();
    (release, thread)
}

async fn changed_config(fixture: &Fixture, before: &Value) -> Value {
    timeout(WAIT, async {
        loop {
            let current = fixture.get(CONFIG).await;
            if current["revision"] != before["revision"] {
                return current;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("source activation did not publish")
}

#[tokio::test]
async fn pending_record_keeps_http_responsive_and_serializes_the_next_work() {
    let mut fixture = Fixture::build(Access::Admin, true, |_, _| {}, true, false).await;
    let before = fixture.get(CONFIG).await;
    let main = source(&before, &fixture.originals["main.dae"]);
    let candidate = main_edit(&fixture);
    let admitted = accepted(fixture.replace(main, &candidate).send().await.unwrap()).await;
    let activation = fixture.next_reload().await;
    assert_eq!(
        fixture.get(CONFIG).await["x-honk"]["store"]["recorded"],
        true
    );
    let (release, locked) = hold_database(&fixture).await;
    activation.send(()).unwrap();

    let active = changed_config(&fixture, &before).await;
    assert_eq!(source(&active, &candidate)["id"], main["id"]);
    assert_eq!(
        active["x-honk"]["store"],
        json!({"kind":"db","revision":1,"parent":null,"recorded":false})
    );
    let (export, _) = download_export(fixture.request(Method::GET, EXPORT), "honk.dae").await;
    assert!(export.contains("fallback: block"));
    assert_eq!(
        fixture.get(admitted["href"].as_str().unwrap()).await["status"],
        "running"
    );

    let request = fixture.validate("syntax", "routing { fallback: direct }");
    let mut queued = tokio::spawn(request.send());
    assert!(
        timeout(Duration::from_millis(50), &mut queued)
            .await
            .is_err()
    );
    release.send(()).unwrap();
    assert!(
        locked.join().unwrap(),
        "record blocked the async runtime until the lock expired"
    );
    assert_eq!(ok(queued.await.unwrap().unwrap()).await["valid"], true);
    assert_eq!(fixture.terminal(&admitted).await["status"], "succeeded");
    assert_eq!(
        fixture.get(CONFIG).await["x-honk"]["store"],
        json!({"kind":"db","revision":2,"parent":1,"recorded":true})
    );
    fixture.shutdown().await;
}

#[tokio::test]
async fn disconnected_management_and_shutdown_retain_pending_record() {
    let mut fixture = Fixture::build(Access::Admin, true, |_, _| {}, true, false).await;
    let before = fixture.get(CONFIG).await;
    let request = fixture
        .request(Method::POST, "/api/v1/nodes")
        .json(&json!({"name":"managed","link":"socks5://127.0.0.1:11080"}));
    let client = tokio::spawn(request.send());
    let activation = fixture.next_reload().await;
    let (release, locked) = hold_database(&fixture).await;
    activation.send(()).unwrap();
    let active = changed_config(&fixture, &before).await;
    assert_eq!(active["x-honk"]["store"]["recorded"], false);
    assert!(
        active["sources"][0]["content"]
            .as_str()
            .unwrap()
            .contains("managed")
    );
    assert!(
        !client.is_finished(),
        "management replied before its revision was durable"
    );
    client.abort();
    assert!(client.await.unwrap_err().is_cancelled());

    let coordinator = fixture.coordinator.take().unwrap();
    let mut shutdown = tokio::spawn(coordinator.shutdown());
    assert!(
        timeout(Duration::from_millis(50), &mut shutdown)
            .await
            .is_err()
    );
    release.send(()).unwrap();
    assert!(
        locked.join().unwrap(),
        "record blocked the async runtime until the lock expired"
    );
    timeout(WAIT, shutdown).await.unwrap().unwrap();
    assert_eq!(
        fixture.get(CONFIG).await["x-honk"]["store"],
        json!({"kind":"db","revision":2,"parent":1,"recorded":true})
    );
    assert_eq!(revisions(&fixture).len(), 2);
    fixture.shutdown().await;
}

#[tokio::test]
async fn historical_content_errors_preserve_the_live_revision() {
    let fixture = Fixture::new_db(Access::Admin).await;
    let db = fixture.database.as_ref().unwrap();
    let loaded = db.load(&HashMap::new(), &mut vec![]).unwrap();
    let current = db
        .promote(
            db.stage(
                &loaded.sources,
                "external",
                crate::native_api::store::db::Origin::Write,
            )
            .unwrap(),
        )
        .unwrap();
    let (_, mut files) = db.revision_detail(1).unwrap().unwrap();
    let request = || {
        fixture
            .request(Method::POST, &format!("{REVISIONS}/1/activate"))
            .send()
    };
    for (content, status, code) in [
        (
            "global { nfqueue_enable: 'private-invalid-value' }".to_owned(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_value",
        ),
        (
            " ".repeat(crate::configuration::MAX_SOURCE_BYTES + 1),
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
        ),
    ] {
        files[0].sha256 = crate::configuration::digest(content.as_bytes());
        files[0].content = content;
        let bytes = files.iter().map(|f| f.content.len()).sum::<usize>();
        let sources = serde_json::to_string(&files).unwrap();
        db.state()
            .strict()
            .execute(
                "UPDATE revision SET sources=?1,content_sha256=?2,bytes=?3 WHERE number=1",
                rusqlite::params![
                    sources,
                    crate::configuration::digest(sources.as_bytes()),
                    bytes as i64
                ],
            )
            .unwrap();
        let body = error(request().await.unwrap(), status, code).await;
        if status == StatusCode::UNPROCESSABLE_ENTITY {
            let rows = &body["error"]["details"]["diagnostics"];
            diagnostics(rows, "source-1", "private-invalid-value");
            assert!(
                rows.as_array()
                    .unwrap()
                    .iter()
                    .any(|r| r["code"] == "invalid-config-value" && r["line"] == 1)
            );
        } else {
            assert_eq!(body["error"]["details"]["stage"], "store");
        }
    }
    db.state()
        .strict()
        .execute(
            "UPDATE revision SET content_sha256='bad' WHERE number=1",
            [],
        )
        .unwrap();
    let failure = error(
        request().await.unwrap(),
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
    )
    .await;
    assert_eq!(failure["error"]["details"]["stage"], "store");
    assert_eq!(db.head().unwrap(), Some(current));
    assert_eq!(fixture.reloads.load(Ordering::SeqCst), 0);
    fixture.shutdown().await;
}

#[tokio::test]
async fn full_validation_cannot_accept_a_corrupt_database_root() {
    let fixture = Fixture::new_db(Access::Admin).await;
    let db = fixture.database.as_ref().unwrap();
    db.state()
        .strict()
        .execute(
            "UPDATE revision SET root='invalid-relative-root' WHERE number=1",
            [],
        )
        .unwrap();
    let result = ok(fixture
        .validate("full", &fixture.originals["main.dae"])
        .send()
        .await
        .unwrap())
    .await;
    assert_eq!(result["valid"], false);
    assert!(result.get("x-honk").is_none());
    assert!(
        result["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "config-store-unavailable")
    );
    assert_eq!(
        db.load(&HashMap::new(), &mut vec![])
            .unwrap_err()
            .diagnostic
            .code,
        "config-store-unavailable"
    );
    fixture.shutdown().await;
}

#[tokio::test]
async fn activation_conditions_use_the_durable_head_before_any_noop() {
    let fixture = Fixture::new_db(Access::Admin).await;
    let db = fixture.database.as_ref().unwrap();
    let activate = || fixture.request(Method::POST, &format!("{REVISIONS}/1/activate"));
    for value in ["1", "*,\"1\"", "", "\"unterminated"] {
        error(
            activate().header("if-match", value).send().await.unwrap(),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        )
        .await;
    }
    error(
        activate()
            .header(
                "if-match",
                reqwest::header::HeaderValue::from_bytes(&[0xff]).unwrap(),
            )
            .send()
            .await
            .unwrap(),
        StatusCode::BAD_REQUEST,
        "invalid_request",
    )
    .await;
    for tag in ["W/\"1\"", "\"2\"", "\"01\""] {
        error(
            activate().header("if-match", tag).send().await.unwrap(),
            StatusCode::PRECONDITION_FAILED,
            "stale_revision",
        )
        .await;
    }
    for request in [
        activate().header("if-match", "*"),
        activate()
            .header("if-match", "W/\"1\", \"2\"")
            .header("if-match", "\"1\""),
    ] {
        let op = accepted(request.send().await.unwrap()).await;
        assert_eq!(fixture.terminal(&op).await["status"], "succeeded");
    }
    db.state().strict().execute("DELETE FROM head", []).unwrap();
    error(
        activate().header("if-match", "*").send().await.unwrap(),
        StatusCode::PRECONDITION_FAILED,
        "stale_revision",
    )
    .await;
    assert_eq!(db.head().unwrap(), None);
    assert_eq!(fixture.reloads.load(Ordering::SeqCst), 0);
    fixture.shutdown().await;
}

#[tokio::test]
async fn queued_revisions_compare_after_the_preceding_activation() {
    let mut fixture = Fixture::build(Access::Admin, true, |_, _| {}, true, false).await;
    let db = Arc::clone(fixture.database.as_ref().unwrap());
    let loaded = db.load(&HashMap::new(), &mut vec![]).unwrap();
    let parent = db
        .promote(
            db.stage(
                &loaded.sources,
                "external",
                crate::native_api::store::db::Origin::Write,
            )
            .unwrap(),
        )
        .unwrap();
    let activate = || {
        fixture
            .request(Method::POST, &format!("{REVISIONS}/1/activate"))
            .header("if-match", format!("\"{parent}\""))
    };
    let first = accepted(activate().send().await.unwrap()).await;
    let second = tokio::spawn(activate().send());
    fixture.next_reload().await.send(()).unwrap();
    assert_eq!(fixture.terminal(&first).await["status"], "succeeded");
    error(
        second.await.unwrap().unwrap(),
        StatusCode::PRECONDITION_FAILED,
        "stale_revision",
    )
    .await;
    assert_eq!(db.head().unwrap(), Some(parent + 1));
    let admitted = accepted(
        fixture
            .request(Method::POST, &format!("{REVISIONS}/1/activate"))
            .header("if-match", format!("\"{}\"", parent + 1))
            .send()
            .await
            .unwrap(),
    )
    .await;
    let running = fixture.next_reload().await;
    db.state()
        .strict()
        .execute("UPDATE head SET active=1", [])
        .unwrap();
    running.send(()).unwrap();
    let terminal = fixture.terminal(&admitted).await;
    assert_eq!(terminal["error"]["code"], "store_unavailable");
    assert_eq!(terminal["error"]["details"]["committed"], true);
    assert_eq!(terminal["error"]["details"]["written"], false);
    assert!(db.blocked());
    assert_eq!(db.head().unwrap(), Some(1));
    fixture.shutdown().await;
}

#[tokio::test]
async fn activation_replay_outlives_the_pruned_revision() {
    let fixture = Fixture::new_db(Access::Admin).await;
    let store = Arc::clone(fixture.database.as_ref().unwrap());
    let edited = main_edit(&fixture);
    std::fs::write(fixture.path("etc/main.dae"), &edited).unwrap();
    let terminal = operation(&fixture, IMPORT, "replace", json!({"replace":true})).await;
    assert_eq!(terminal["status"], "succeeded", "{terminal}");
    let activate = || {
        fixture
            .request(Method::POST, &format!("{REVISIONS}/1/activate"))
            .header("idempotency-key", "rollback")
            .header("if-match", "\"2\"")
            .json(&json!({}))
            .send()
    };
    let first = accepted(activate().await.unwrap()).await;
    assert_eq!(fixture.terminal(&first).await["status"], "succeeded");
    // Retention pruned the source revision before the client retried.
    store
        .state()
        .strict()
        .execute("DELETE FROM revision WHERE number = 1", [])
        .unwrap();
    let replay = accepted(activate().await.unwrap()).await;
    assert_eq!(replay["operation_id"], first["operation_id"]);
    fixture.shutdown().await;
}

#[tokio::test]
async fn failed_record_blocks_writes_until_head_is_activated_again() {
    let fixture = Fixture::new_db(Access::Admin).await;
    let store = Arc::clone(fixture.database.as_ref().unwrap());
    store.fail_promote.store(true, Ordering::SeqCst);
    let before = fixture.get(CONFIG).await;
    let main = source(&before, &fixture.originals["main.dae"]);
    let candidate = main_edit(&fixture);
    let admitted = accepted(fixture.replace(main, &candidate).send().await.unwrap()).await;
    let terminal = fixture.terminal(&admitted).await;
    assert_eq!(terminal["status"], "failed", "{terminal}");
    assert_eq!(terminal["error"]["code"], "store_unavailable");
    let details = &terminal["error"]["details"];
    assert_eq!(details["committed"], true);
    assert_eq!(details["written"], false);
    assert!(details["active_generation_id"].is_string(), "{details}");
    assert!(details.get("stage").is_none());
    assert_eq!(store.head().unwrap(), Some(1));
    let config = fixture.get(CONFIG).await;
    assert_eq!(
        config["x-honk"]["store"],
        json!({"kind":"db","revision":1,"parent":null,"recorded":false})
    );
    let capabilities = fixture.get("/api/v1/capabilities").await;
    assert_eq!(capabilities["resources"]["config"]["writable"], false);
    assert_eq!(capabilities["resources"]["config"]["create"], false);
    let response = fixture
        .request(Method::POST, "/api/v1/config/sources")
        .json(&json!({"path":"config.d/new.dae","content":""}))
        .send()
        .await
        .unwrap();
    error(response, StatusCode::NOT_FOUND, "capability_not_supported").await;
    assert_eq!(
        capabilities["resources"]["x-honk"]["config_revisions"]["can_activate"],
        true
    );
    download_export(fixture.request(Method::GET, EXPORT), "honk.dae").await;
    let running = source(&config, &candidate);
    assert_eq!(running["writable"], false);
    assert!(
        config["sources"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["read_only_reason"] == "store_blocked")
    );
    let again = candidate.replace("fallback: block", "fallback: direct");
    let response = fixture.replace(running, &again).send().await.unwrap();
    let body = error(
        response,
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
    )
    .await;
    assert_eq!(body["error"]["details"]["stage"], "store");

    store.fail_promote.store(false, Ordering::SeqCst);
    let reloads = fixture.reloads.load(Ordering::SeqCst);
    let resync = || fixture.request(Method::POST, &format!("{REVISIONS}/1/activate"));
    error(
        resync().header("if-match", "\"2\"").send().await.unwrap(),
        StatusCode::PRECONDITION_FAILED,
        "stale_revision",
    )
    .await;
    assert!(store.blocked());
    let admitted = accepted(resync().header("if-match", "\"1\"").send().await.unwrap()).await;
    let terminal = fixture.terminal(&admitted).await;
    assert_eq!(terminal["status"], "succeeded", "{terminal}");
    assert_eq!(fixture.reloads.load(Ordering::SeqCst), reloads + 1);
    assert_eq!(store.head().unwrap(), Some(1));
    assert_eq!(revisions(&fixture).len(), 1);
    let config = fixture.get(CONFIG).await;
    assert_eq!(config["x-honk"]["store"]["recorded"], true);
    assert!(
        config["sources"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row.get("read_only_reason").is_none())
    );
    source(&config, &fixture.originals["main.dae"]);
    let capabilities = fixture.get("/api/v1/capabilities").await;
    assert_eq!(capabilities["resources"]["config"]["writable"], true);
    fixture.shutdown().await;
}

#[tokio::test]
async fn unconfirmed_activation_blocks_writes() {
    let fixture = Fixture::new_db(Access::Admin).await;
    let store = Arc::clone(fixture.database.as_ref().unwrap());
    fixture
        .reject_reloads
        .store(ReloadBehavior::Drop as u8, Ordering::SeqCst);
    let before = fixture.get(CONFIG).await;
    let main = source(&before, &fixture.originals["main.dae"]);
    let operation = accepted(
        fixture
            .replace(main, &main_edit(&fixture))
            .send()
            .await
            .unwrap(),
    )
    .await;
    let terminal = fixture.terminal(&operation).await;
    assert_eq!(terminal["status"], "failed", "{terminal}");
    assert_eq!(terminal["error"]["code"], "activation_unconfirmed");
    assert_eq!(
        terminal["error"]["details"],
        json!({"committed":null,"written":false})
    );
    assert_eq!(store.head().unwrap(), Some(1));
    assert_eq!(
        fixture.get(CONFIG).await["x-honk"]["store"]["recorded"],
        false
    );
    fixture
        .reject_reloads
        .store(ReloadBehavior::Apply as u8, Ordering::SeqCst);
    fixture.shutdown().await;
}

const CLASH: &str = "clash-listener-token";

#[tokio::test]
async fn db_mode_never_returns_or_keeps_listener_secret_values() {
    let fixture = Fixture::new_db_custom(Access::Admin, |_, files| {
        let auth = files.get_mut("auth.dae").unwrap();
        *auth = auth.replace(
            &format!("secret: '{SECRET}'"),
            &format!("secret: 'overridden-listener-token'\n secret: '{SECRET}'"),
        );
        auth.push_str(&format!(
            "experimental {{ clash_api {{ secret: '{CLASH}' }} }}\n"
        ));
    })
    .await;
    let store = Arc::clone(fixture.database.as_ref().unwrap());
    let leaked = |text: &str| {
        [SECRET, CLASH, "overridden-listener-token"]
            .iter()
            .any(|secret| text.contains(secret))
    };
    let stored = store.load(&HashMap::new(), &mut Vec::new()).unwrap();
    assert_eq!(stored.config.experimental.clash_api.secret, CLASH);
    assert!(stored.sources.iter().all(|source| !leaked(&source.content)));
    assert!(!leaked(&fixture.get(CONFIG).await.to_string()));
    assert!(!leaked(&fixture.get(REVISIONS).await.to_string()));
    let bare = fixture.path("bare.dae");
    crate::native_api::store::db::export_to(&fixture.path("state"), &bare, false).unwrap();
    assert!(!leaked(&std::fs::read_to_string(&bare).unwrap()));

    // A copy survives stripping, so import refuses rather than store it.
    let copied = format!(
        "{}# old {CLASH} copied here\n",
        fixture.originals["main.dae"]
    );
    std::fs::write(fixture.path("etc/main.dae"), &copied).unwrap();
    error(
        import_request(&fixture, "copy", true).await,
        StatusCode::UNPROCESSABLE_ENTITY,
        "unsupported_value",
    )
    .await;
    assert_eq!(store.head().unwrap(), Some(1));
    fixture.shutdown().await;
}
