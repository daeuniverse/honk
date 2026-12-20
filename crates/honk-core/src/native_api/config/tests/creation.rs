//! POST /config/sources: a new file an include pattern loads.

use super::*;

const SOURCES: &str = "/api/v1/config/sources";
const NEW: &str = "config.d/proxies.dae";
const CONTENT: &str = "# Added through the API.\n";

/// Adds `include { 'config.d/*.dae' }` and the directory it names, in either tree.
fn with_include(root: &Path, originals: &mut HashMap<&'static str, String>) {
    for tree in ["", "etc"] {
        std::fs::create_dir_all(root.join(tree).join("config.d")).unwrap();
    }
    let main = originals.get_mut("main.dae").unwrap();
    *main = main.replace("'locked.dae'\n", "'locked.dae'\n 'config.d/*.dae'\n");
}

impl Fixture {
    fn create(&self, path: &str, content: &str) -> reqwest::RequestBuilder {
        self.request(Method::POST, SOURCES)
            .json(&json!({"path":path,"content":content}))
    }

    fn include_in(&self, path: &str, content: &str, parent: &Value) -> reqwest::RequestBuilder {
        self.request(Method::POST, SOURCES)
            .json(&json!({"path":path,"content":content,"include_in":{"source_id":parent["id"]}}))
    }
}

fn listed(config: &Value, path: &str) -> bool {
    config["sources"]
        .as_array()
        .unwrap()
        .iter()
        .any(|source| source["path"] == path)
}

#[tokio::test]
async fn created_source_is_loaded_listed_and_never_overwritten() {
    let fixture = Fixture::new_custom(Access::Admin, false, with_include).await;
    let capabilities = fixture.get("/api/v1/capabilities").await;
    assert_eq!(capabilities["resources"]["config"]["create"], true);
    let operation = accepted(
        fixture
            .create(NEW, CONTENT)
            .header("idempotency-key", "create")
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(operation["kind"], "reload");
    assert_eq!(fixture.terminal(&operation).await["status"], "succeeded");
    let replay = fixture
        .create(NEW, CONTENT)
        .header("idempotency-key", "create")
        .send();
    let replay = accepted(replay.await.unwrap()).await;
    assert_eq!(replay["operation_id"], operation["operation_id"]);
    let path = fixture.path(NEW);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), CONTENT);
    assert_eq!(
        std::fs::metadata(&path).unwrap().mode() & 0o7777,
        0o640,
        "the entry's mode"
    );
    let config = fixture.get(CONFIG).await;
    assert!(listed(&config, NEW));
    assert_eq!(source(&config, CONTENT)["path"], NEW);

    let before = disk(fixture.directory.path());
    let response = fixture.create(NEW, "# Other.\n").send().await.unwrap();
    let body = error(response, StatusCode::CONFLICT, "state_conflict").await;
    assert_eq!(body["error"]["details"]["reason"], "already_exists");
    assert_eq!(disk(fixture.directory.path()), before);
    fixture.shutdown().await;
}

#[tokio::test]
async fn refused_creations_write_nothing() {
    let outside = tempfile::tempdir().unwrap();
    let escape = outside.path().to_owned();
    let fixture = Fixture::new_custom(Access::Admin, false, |root, originals| {
        with_include(root, originals);
        std::os::unix::fs::symlink(&escape, root.join("config.d/out")).unwrap();
    })
    .await;
    let before = disk(fixture.directory.path());
    for path in [
        "../x.dae",
        "config.d/../x.dae",
        "/etc/x.dae",
        "config.d//x.dae",
        "./config.d/x.dae",
        "config.d/x.txt",
        ".dae",
        "config.d/x\u{1}.dae",
        "config.d/out/x.dae",
    ] {
        let response = fixture.create(path, CONTENT).send().await.unwrap();
        error(response, StatusCode::BAD_REQUEST, "invalid_request").await;
    }
    let main = source(&fixture.get(CONFIG).await, &fixture.originals["main.dae"])["id"].clone();

    let response = fixture.create("extra.dae", CONTENT).send().await.unwrap();
    let body = error(
        response,
        StatusCode::UNPROCESSABLE_ENTITY,
        "unsupported_value",
    )
    .await;
    let rows = &body["error"]["details"]["diagnostics"];
    assert_eq!(rows[0]["code"], "source-not-included");
    assert_eq!(rows[0]["source_id"], main);
    assert!(rows[0]["line"].is_null());

    let response = fixture.create(NEW, "routing {\n").send().await.unwrap();
    let body = error(
        response,
        StatusCode::UNPROCESSABLE_ENTITY,
        "unsupported_value",
    )
    .await;
    let rows = &body["error"]["details"]["diagnostics"];
    assert!(
        rows.as_array()
            .unwrap()
            .iter()
            .all(|row| row["source_id"] != main)
    );

    let response = fixture
        .create(NEW, &format!("# {SECRET}\n"))
        .send()
        .await
        .unwrap();
    error(response, StatusCode::FORBIDDEN, "permission_denied").await;
    let response = fixture
        .create(NEW, "experimental { native_api { enabled: false } }\n")
        .send()
        .await
        .unwrap();
    error(response, StatusCode::FORBIDDEN, "permission_denied").await;

    assert_eq!(disk(fixture.directory.path()), before);
    assert!(std::fs::read_dir(outside.path()).unwrap().next().is_none());
    assert_eq!(fixture.reloads.load(Ordering::SeqCst), 0);
    fixture.shutdown().await;
}

#[tokio::test]
async fn directory_swapped_before_the_rename_writes_nothing() {
    let fixture = Fixture::new_custom(Access::Admin, false, with_include).await;
    let (entered, release) = fixture.pause_before_replace();
    let request = fixture.create(NEW, CONTENT).send();
    let swap = async {
        entered.await.unwrap();
        let directory = fixture.path("config.d");
        let moved = fixture.path("moved.d");
        std::fs::rename(&directory, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, &directory).unwrap();
        release.send(()).unwrap();
    };
    let (response, ()) = tokio::join!(request, swap);
    let body = error(response.unwrap(), StatusCode::CONFLICT, "state_conflict").await;
    assert_eq!(body["error"]["details"]["reason"], "concurrent_change");
    assert!(
        std::fs::read_dir(fixture.path("moved.d"))
            .unwrap()
            .next()
            .is_none()
    );
    assert_eq!(fixture.reloads.load(Ordering::SeqCst), 0);
    fixture.shutdown().await;
}

#[tokio::test]
async fn failed_activation_keeps_the_created_file() {
    let fixture = Fixture::new_custom(Access::Admin, false, with_include).await;
    let before = fixture.get(CONFIG).await;
    fixture
        .reject_reloads
        .store(ReloadBehavior::Reject as u8, Ordering::SeqCst);
    let operation = accepted(fixture.create(NEW, CONTENT).send().await.unwrap()).await;
    let failed = fixture.terminal(&operation).await;
    assert_eq!(failed["status"], "failed");
    assert_eq!(failed["error"]["code"], "reload_rejected");
    assert_eq!(failed["error"]["details"]["written"], true);
    assert_eq!(failed["error"]["details"]["committed"], false);
    assert_eq!(std::fs::read_to_string(fixture.path(NEW)).unwrap(), CONTENT);
    assert_eq!(fixture.get(CONFIG).await, before);

    // A degraded commit is active; the failure says so.
    fixture
        .reject_reloads
        .store(ReloadBehavior::Degraded as u8, Ordering::SeqCst);
    let other = "config.d/other.dae";
    let operation = accepted(
        fixture
            .create(
                other,
                "routing {\n domain(full:activation.test) -> block\n}\n",
            )
            .send()
            .await
            .unwrap(),
    )
    .await;
    let failed = fixture.terminal(&operation).await;
    assert_eq!(failed["status"], "failed");
    assert_eq!(failed["error"]["details"]["written"], true);
    assert_eq!(failed["error"]["details"]["committed"], true);
    assert!(failed["error"]["details"]["active_generation_id"].is_string());
    assert!(fixture.path(other).exists());
    fixture.shutdown().await;
}

#[tokio::test]
async fn creation_is_allowed_when_the_main_source_holds_the_api_secret() {
    let fixture = Fixture::new_custom(Access::Admin, false, |root, files| {
        with_include(root, files);
        let auth = files.remove("auth.dae").unwrap();
        let main = files.get_mut("main.dae").unwrap();
        *main = main.replace(" 'auth.dae'\n", "");
        main.push_str(&auth);
    })
    .await;
    let capabilities = fixture.get("/api/v1/capabilities").await;
    assert_eq!(capabilities["resources"]["config"]["create"], true);
    assert_eq!(
        capabilities["resources"]["config"]["x-honk"]["create_include_in"],
        false
    );
    let config = fixture.get(CONFIG).await;
    let refused = fixture
        .include_in(NEW, CONTENT, &config["sources"][0])
        .header("if-match", "*")
        .send()
        .await
        .unwrap();
    let body = error(refused, StatusCode::FORBIDDEN, "permission_denied").await;
    assert_eq!(body["error"]["details"]["reason"], "listener_secret_source");
    let operation = accepted(fixture.create(NEW, CONTENT).send().await.unwrap()).await;
    assert_eq!(fixture.terminal(&operation).await["status"], "succeeded");
    assert!(listed(&fixture.get(CONFIG).await, NEW));
    fixture.shutdown().await;
}

#[tokio::test]
async fn database_store_records_the_new_source_as_a_revision() {
    let fixture = Fixture::new_db_custom(Access::Admin, with_include).await;
    let operation = accepted(fixture.create(NEW, CONTENT).send().await.unwrap()).await;
    assert_eq!(fixture.terminal(&operation).await["status"], "succeeded");
    assert!(listed(&fixture.get(CONFIG).await, NEW));
    let list = fixture.get("/api/v1/x-honk/config/revisions").await;
    assert_eq!(list["active"], 2);
    assert_eq!(list["revisions"][0]["revision"], 2);
    assert!(
        list["revisions"][0]["sources"]
            .as_array()
            .unwrap()
            .iter()
            .any(|source| source["path"] == NEW)
    );
    assert!(!fixture.path("etc").join(NEW).exists());

    let response = fixture.create(NEW, CONTENT).send().await.unwrap();
    let body = error(response, StatusCode::CONFLICT, "state_conflict").await;
    assert_eq!(body["error"]["details"]["reason"], "already_exists");
    fixture.shutdown().await;
}

#[tokio::test]
async fn create_cannot_overwrite_a_stored_child_absent_from_the_accepted_snapshot() {
    let fixture = Fixture::new_db_custom(Access::Admin, with_include).await;
    let db = fixture.database.as_ref().unwrap();
    let target = db.entry().parent().unwrap().join(NEW);
    let overlay = HashMap::from([(target.clone(), Arc::from(CONTENT))]);
    let loaded = db.load(&overlay, &mut vec![]).unwrap();
    let pending = db
        .stage(
            &loaded.sources,
            "external",
            crate::native_api::store::db::Origin::Write,
        )
        .unwrap();
    let head = db.promote(pending).unwrap();
    let before = fixture.get(CONFIG).await;
    assert!(!listed(&before, NEW));
    for request in [
        fixture.create(NEW, "# replacement"),
        fixture
            .include_in(NEW, "# replacement", &before["sources"][0])
            .header("if-match", "*"),
    ] {
        let body = error(
            request.send().await.unwrap(),
            StatusCode::CONFLICT,
            "state_conflict",
        )
        .await;
        assert_eq!(body["error"]["details"]["reason"], "already_exists");
    }
    assert_eq!(db.head().unwrap(), Some(head));
    assert_eq!(
        db.load_revision(head, &mut vec![])
            .unwrap()
            .unwrap()
            .sources
            .iter()
            .find(|s| s.path == target)
            .unwrap()
            .content
            .as_ref(),
        CONTENT
    );
    assert_eq!(fixture.reloads.load(Ordering::SeqCst), 0);
    fixture.shutdown().await;
}

#[tokio::test]
async fn concurrent_source_edit_is_not_a_failed_entry_precondition() {
    for database in [false, true] {
        for include in [false, true] {
            let fixture = if database {
                Fixture::new_db_custom(Access::Admin, with_include).await
            } else {
                Fixture::new_custom(Access::Admin, false, with_include).await
            };
            let before = fixture.get(CONFIG).await;
            let request = if include {
                fixture
                    .include_in(NEW, CONTENT, &before["sources"][0])
                    .header("if-match", etag(&before["sources"][0]))
            } else {
                fixture.create(NEW, CONTENT)
            };
            let (entered, release) = fixture.pause_before_replace();
            let moved = async {
                entered.await.unwrap();
                if let Some(db) = &fixture.database {
                    let loaded = db.load(&HashMap::new(), &mut vec![]).unwrap();
                    let pending = db
                        .stage(
                            &loaded.sources,
                            "external",
                            crate::native_api::store::db::Origin::Write,
                        )
                        .unwrap();
                    db.promote(pending).unwrap();
                } else {
                    std::fs::write(fixture.path("editable.dae"), "# concurrent editor\n").unwrap();
                }
                release.send(()).unwrap();
            };
            let (response, ()) = tokio::join!(request.send(), moved);
            let body = error(response.unwrap(), StatusCode::CONFLICT, "state_conflict").await;
            assert_eq!(body["error"]["details"]["reason"], "concurrent_change");
            assert_eq!(fixture.reloads.load(Ordering::SeqCst), 0);
            fixture.shutdown().await;
        }
    }
}

#[tokio::test]
async fn db_include_in_fences_parent_and_promotes_both_sources_once() {
    let fixture = Fixture::new_db_custom(Access::Admin, with_include).await;
    let before = fixture.get(CONFIG).await;
    let main = &before["sources"][0];
    let capabilities = fixture.get("/api/v1/capabilities").await;
    assert_eq!(
        capabilities["resources"]["config"]["x-honk"]["create_include_in"],
        true
    );
    let create = || fixture.include_in("extra.dae", CONTENT, main);
    for tag in ["\"old\"".to_owned(), format!("W/{}", etag(main))] {
        error(
            create().header("if-match", tag).send().await.unwrap(),
            StatusCode::PRECONDITION_FAILED,
            "stale_revision",
        )
        .await;
    }
    let db = fixture.database.as_ref().unwrap();
    assert_eq!(db.head().unwrap(), Some(1));
    assert_eq!(fixture.reloads.load(Ordering::SeqCst), 0);
    let op = accepted(
        create()
            .header("if-match", etag(main))
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(fixture.terminal(&op).await["status"], "succeeded");
    let stored = db.load_revision(2, &mut Vec::new()).unwrap().unwrap();
    let after = fixture.get(CONFIG).await;
    let expected = fixture.originals["main.dae"].replace(
        " 'config.d/*.dae'\n",
        " 'config.d/*.dae'\n    'extra.dae'\n",
    );
    assert_eq!(source(&after, &expected)["id"], main["id"]);
    assert_eq!(source(&after, CONTENT)["parent_source_id"], main["id"]);
    assert_eq!(stored.sources[0].content.as_ref(), expected);
    assert!(stored.sources.iter().any(|s| s.path.ends_with("extra.dae")
        && s.parent == Some(0)
        && s.content.as_ref() == CONTENT));
    assert_eq!(db.head().unwrap(), Some(2));
    assert_eq!(fixture.reloads.load(Ordering::SeqCst), 1);
    assert!(!fixture.path("etc/extra.dae").exists());

    let current = &after["sources"][0];
    let op = accepted(
        fixture
            .include_in(NEW, "# glob\n", current)
            .header("if-match", etag(current))
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(fixture.terminal(&op).await["status"], "succeeded");
    let after_glob = fixture.get(CONFIG).await;
    assert_eq!(etag(&after_glob["sources"][0]), etag(current));
    assert_eq!(
        source(&after_glob, "# glob\n")["parent_source_id"],
        current["id"]
    );
    fixture.shutdown().await;
}

#[tokio::test]
async fn include_in_rejects_invalid_parent_path_and_conditions_without_activation() {
    let fixture = Fixture::new_db(Access::Admin).await;
    let before = fixture.get(CONFIG).await;
    let main = &before["sources"][0];
    let create = || fixture.include_in("extra.dae", CONTENT, main);
    let bad = StatusCode::BAD_REQUEST;
    error(
        create().send().await.unwrap(),
        StatusCode::PRECONDITION_REQUIRED,
        "precondition_required",
    )
    .await;
    for req in [
        create().header("if-match", "unquoted"),
        create()
            .header("if-match", etag(main))
            .header("if-match", etag(main)),
        create().header(
            "if-match",
            reqwest::header::HeaderValue::from_bytes(&[0x80]).unwrap(),
        ),
        fixture.create("extra.dae", CONTENT).header("if-match", "*"),
        fixture
            .include_in("extra.dae", CONTENT, &json!({"id":""}))
            .header("if-match", "*"),
        fixture.request(Method::POST, SOURCES).json(
            &json!({"path":"extra.dae","content":"","include_in":{"source_id":"x","unknown":1}}),
        ),
    ] {
        error(req.send().await.unwrap(), bad, "invalid_request").await;
    }
    error(
        fixture
            .include_in("extra.dae", CONTENT, &json!({"id":"missing"}))
            .header("if-match", "*")
            .send()
            .await
            .unwrap(),
        StatusCode::NOT_FOUND,
        "resource_not_found",
    )
    .await;
    error(
        fixture
            .include_in("extra.dae", CONTENT, &before["sources"][1])
            .header("if-match", "*")
            .send()
            .await
            .unwrap(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "unsupported_value",
    )
    .await;
    for path in ["main.dae", "editable.dae"] {
        error(
            fixture
                .include_in(path, CONTENT, main)
                .header("if-match", etag(main))
                .send()
                .await
                .unwrap(),
            StatusCode::CONFLICT,
            "state_conflict",
        )
        .await;
    }
    for path in [
        "*.dae", "?.dae", "[x].dae", "a b.dae", "a'b.dae", "a\"b.dae", "#.dae", "{x}.dae",
        "a\\b.dae",
    ] {
        error(
            fixture
                .include_in(path, CONTENT, main)
                .header("if-match", etag(main))
                .send()
                .await
                .unwrap(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_value",
        )
        .await;
    }
    for (path, content, reason) in [
        (
            format!("{SECRET}.dae"),
            CONTENT.to_owned(),
            "listener_secret_in_content",
        ),
        (
            "extra.dae".into(),
            format!("# {SECRET}"),
            "listener_secret_in_content",
        ),
        (
            "extra.dae".into(),
            "experimental { native_api { secret: 'different' } }".into(),
            "listener_secret_source",
        ),
        (
            "extra.dae".into(),
            "global { data_dir: '/different' }".into(),
            "listener_settings_changed",
        ),
    ] {
        let body = error(
            fixture
                .include_in(&path, &content, main)
                .header("if-match", etag(main))
                .send()
                .await
                .unwrap(),
            StatusCode::FORBIDDEN,
            "permission_denied",
        )
        .await;
        assert_eq!(body["error"]["details"]["reason"], reason);
    }
    assert_eq!(fixture.get(CONFIG).await, before);
    assert_eq!(fixture.database.as_ref().unwrap().head().unwrap(), Some(1));
    assert_eq!(fixture.reloads.load(Ordering::SeqCst), 0);
    fixture.shutdown().await;
}

#[tokio::test]
async fn file_include_in_publishes_child_then_entry_and_leaves_matching_glob_alone() {
    let fixture = Fixture::new_custom(Access::Admin, false, with_include).await;
    let capabilities = fixture.get("/api/v1/capabilities").await;
    assert_eq!(
        capabilities["resources"]["config"]["x-honk"]["create_include_in"],
        true
    );
    let entry = fixture.path("main.dae");
    for (path, edit) in [(NEW, false), ("extra.dae", true)] {
        let config = fixture.get(CONFIG).await;
        let main = &config["sources"][0];
        let original = std::fs::read_to_string(&entry).unwrap();
        let inode = std::fs::metadata(&entry).unwrap().ino();
        let op = accepted(
            fixture
                .include_in(path, CONTENT, main)
                .header("if-match", etag(main))
                .send()
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(fixture.terminal(&op).await["status"], "succeeded");
        let expected = if edit {
            original.replace(
                " 'config.d/*.dae'\n",
                " 'config.d/*.dae'\n    'extra.dae'\n",
            )
        } else {
            original
        };
        assert_eq!(std::fs::read_to_string(&entry).unwrap(), expected);
        let metadata = std::fs::metadata(&entry).unwrap();
        assert_eq!(metadata.ino() != inode, edit);
        assert_eq!(metadata.mode() & 0o7777, 0o640);
        assert_eq!(
            std::fs::metadata(fixture.path(path)).unwrap().mode() & 0o7777,
            0o640
        );
        assert_eq!(
            std::fs::read_to_string(fixture.path(path)).unwrap(),
            CONTENT
        );
        let config = fixture.get(CONFIG).await;
        let row = config["sources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["path"] == path)
            .unwrap();
        assert_eq!(row["parent_source_id"], main["id"]);
    }
    fixture.shutdown().await;
}

#[tokio::test]
async fn file_include_in_reports_partial_after_child_install() {
    let fixture = Fixture::new(Access::Admin, false).await;
    let before = fixture.get(CONFIG).await;
    let main = &before["sources"][0];
    let child = fixture.path("extra.dae");
    let unrelated = fixture.path("editable.dae");
    let service = Arc::clone(&fixture.service);
    *fixture.service.before_replace.lock() = Some(Box::new(move || {
        *service.before_replace.lock() = Some(Box::new(move || {
            assert_eq!(std::fs::read_to_string(child).unwrap(), CONTENT);
            std::fs::write(unrelated, "# external edit\n").unwrap();
        }));
    }));
    let response = fixture
        .include_in("extra.dae", CONTENT, main)
        .header("if-match", etag(main))
        .send()
        .await
        .unwrap();
    assert!(response.headers().get("retry-after").is_none());
    let body = error(
        response,
        StatusCode::SERVICE_UNAVAILABLE,
        "temporarily_unavailable",
    )
    .await;
    assert_eq!(
        body["error"]["details"],
        json!({"stage":"partial_replace","written":true,"committed":false})
    );
    assert_eq!(
        std::fs::read_to_string(fixture.path("extra.dae")).unwrap(),
        CONTENT
    );
    assert_eq!(
        std::fs::read_to_string(fixture.path("main.dae")).unwrap(),
        fixture.originals["main.dae"]
    );
    assert_eq!(fixture.get(CONFIG).await, before);
    assert_eq!(fixture.reloads.load(Ordering::SeqCst), 0);
    fixture.shutdown().await;
}

#[tokio::test]
async fn file_include_in_rechecks_parent_even_for_a_glob_and_never_overwrites() {
    for path in [NEW, "extra.dae"] {
        let fixture = Fixture::new_custom(Access::Admin, false, with_include).await;
        let before = fixture.get(CONFIG).await;
        let main = &before["sources"][0];
        let child = fixture.path(path);
        let entry = fixture.path("main.dae");
        let concurrent = format!("{}# external edit\n", fixture.originals["main.dae"]);
        let changed = concurrent.clone();
        *fixture.service.before_replace.lock() =
            Some(Box::new(move || std::fs::write(entry, changed).unwrap()));
        let response = fixture
            .include_in(path, CONTENT, main)
            .header("if-match", etag(main))
            .send()
            .await
            .unwrap();
        error(response, StatusCode::PRECONDITION_FAILED, "stale_revision").await;
        assert!(!child.exists());
        assert_eq!(
            std::fs::read_to_string(fixture.path("main.dae")).unwrap(),
            concurrent
        );
        let child = fixture.path(path);
        *fixture.service.before_replace.lock() = Some(Box::new(move || {
            std::fs::write(child, "concurrent").unwrap()
        }));
        let response = fixture
            .include_in(path, CONTENT, main)
            .header("if-match", "*")
            .send()
            .await
            .unwrap();
        error(response, StatusCode::CONFLICT, "state_conflict").await;
        assert_eq!(
            std::fs::read_to_string(fixture.path(path)).unwrap(),
            "concurrent"
        );
        assert_eq!(
            std::fs::read_to_string(fixture.path("main.dae")).unwrap(),
            concurrent
        );
        assert_eq!(fixture.reloads.load(Ordering::SeqCst), 0);
        fixture.shutdown().await;
    }
}

#[tokio::test]
async fn file_include_in_missing_directory_rejects_before_writing() {
    let fixture = Fixture::new(Access::Admin, false).await;
    let config = fixture.get(CONFIG).await;
    let main = &config["sources"][0];
    let before = disk(fixture.directory.path());
    let response = fixture
        .include_in("missing/extra.dae", CONTENT, main)
        .header("if-match", etag(main))
        .send()
        .await
        .unwrap();
    let body = error(response, StatusCode::BAD_REQUEST, "invalid_request").await;
    assert!(body["error"]["details"].get("written").is_none());
    assert_eq!(disk(fixture.directory.path()), before);
    assert_eq!(fixture.reloads.load(Ordering::SeqCst), 0);
    fixture.shutdown().await;
}

#[tokio::test]
async fn file_include_in_rejects_directory_aliases_and_indirect_children() {
    let fixture = Fixture::new_custom(Access::Admin, false, |root, files| {
        std::fs::create_dir(root.join("parts")).unwrap();
        std::os::unix::fs::symlink(root.join("parts"), root.join("alias")).unwrap();
        files
            .get_mut("editable.dae")
            .unwrap()
            .push_str("include { 'parts/*.dae' }\n");
    })
    .await;
    let before = fixture.get(CONFIG).await;
    let main = &before["sources"][0];
    for (path, status, code) in [
        (
            "alias/extra.dae",
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            "parts/extra.dae",
            StatusCode::UNPROCESSABLE_ENTITY,
            "unsupported_value",
        ),
    ] {
        let response = fixture
            .include_in(path, CONTENT, main)
            .header("if-match", etag(main))
            .send()
            .await
            .unwrap();
        error(response, status, code).await;
    }
    std::fs::hard_link(fixture.path("main.dae"), fixture.path("hard.dae")).unwrap();
    let response = fixture
        .include_in("hard.dae", CONTENT, main)
        .header("if-match", etag(main))
        .send()
        .await
        .unwrap();
    error(response, StatusCode::CONFLICT, "state_conflict").await;
    assert_eq!(
        std::fs::read_to_string(fixture.path("main.dae")).unwrap(),
        fixture.originals["main.dae"]
    );
    assert!(!fixture.path("parts/extra.dae").exists());
    assert_eq!(fixture.reloads.load(Ordering::SeqCst), 0);
    fixture.shutdown().await;
}
