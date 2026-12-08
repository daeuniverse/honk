use super::*;

const GROUPS: &str = "/api/v1/groups";
const STATE_CONFLICT: (StatusCode, &str) = (StatusCode::CONFLICT, "state_conflict");
const PERMISSION_DENIED: (StatusCode, &str) = (StatusCode::FORBIDDEN, "permission_denied");
const NOT_SUPPORTED: (StatusCode, &str) = (StatusCode::NOT_FOUND, "capability_not_supported");

async fn fixture_with(access: Access, sources: &[(&'static str, &str)]) -> Fixture {
    Fixture::new_custom(access, false, |_, originals| {
        for (file, content) in sources {
            originals.insert(*file, (*content).to_owned());
        }
    })
    .await
}

/// The id of the row called `name` in a group or provider listing.
fn id_of(rows: &Value, name: &str) -> Option<String> {
    let row = rows.as_array()?.iter().find(|row| row["name"] == name)?;
    Some(row["id"].as_str()?.to_owned())
}

async fn group_path(fixture: &Fixture, name: &str) -> String {
    let id = id_of(&fixture.get(GROUPS).await, name).unwrap();
    format!("{GROUPS}/{id}")
}

async fn deleted(fixture: &Fixture, path: &str) -> Value {
    ok(fixture.request(Method::DELETE, path).send().await.unwrap()).await
}

/// Deletes group `name`, expects the refusal, and checks nothing changed.
async fn refuse(fixture: &Fixture, name: &str, (status, code): (StatusCode, &str)) -> Value {
    let before = fixture.get(CONFIG).await;
    let original = disk(fixture.directory.path());
    let path = group_path(fixture, name).await;
    let response = fixture.request(Method::DELETE, &path).send().await.unwrap();
    let refused = error(response, status, code).await;
    assert_eq!(disk(fixture.directory.path()), original);
    assert_eq!(fixture.get(CONFIG).await, before);
    assert!(id_of(&fixture.get(GROUPS).await, name).is_some());
    refused
}

#[tokio::test]
async fn deleting_an_unreferenced_group_removes_its_declaration() {
    let source = concat!(
        "group {\n managed {\n  filter: name(keyword:managed)\n }\n",
        " kept { filter: name(keyword:kept) }\n}\n",
    );
    let fixture = fixture_with(Access::Admin, &[("editable.dae", source)]).await;
    assert_eq!(
        fixture.get("/api/v1/capabilities").await["resources"]["groups"]["can_delete"],
        true
    );
    let before = fixture.get(CONFIG).await;
    let path = group_path(&fixture, "managed").await;
    assert_eq!(deleted(&fixture, &path).await, json!({"deleted":1}));
    assert_eq!(
        std::fs::read_to_string(fixture.path("editable.dae")).unwrap(),
        "group {\n kept { filter: name(keyword:kept) }\n}\n"
    );
    let after = fixture.get(CONFIG).await;
    assert_ne!(after["revision"], before["revision"]);
    assert_ne!(after["generation_id"], before["generation_id"]);
    let groups = fixture.get(GROUPS).await;
    assert!(id_of(&groups, "managed").is_none());
    assert!(id_of(&groups, "kept").is_some());
    for path in [path, format!("{GROUPS}/unknown")] {
        assert_eq!(deleted(&fixture, &path).await, json!({"deleted":0}));
    }
    assert_eq!(fixture.get(CONFIG).await, after);
    fixture.shutdown().await;
}

type Expect = fn(&Value, &Value) -> Value;

#[tokio::test]
async fn a_referenced_group_is_kept_and_the_conflict_names_its_references() {
    // A source tail, and the lists it yields given the group and provider listings.
    let cases: [(&str, Expect); 3] = [
        (
            concat!(
                " outer { filter: group('managed') }\n}\n",
                "routing {\n domain(example.test) -> managed\n}\n",
            ),
            |groups, _| json!({"routing_rules":[1],"groups":[id_of(groups, "outer")]}),
        ),
        (
            // The geodata route inherits an unset value from assets.route.
            "}\nassets {\n route: managed\n}\n",
            |_, _| json!({"download_routes":["assets.route","assets.geodata.route"]}),
        ),
        (
            "}\nsubscription {\n feed: 'http://127.0.0.1:9/feed' {\n  route: managed\n }\n}\n",
            |_, providers| json!({"providers":[id_of(&providers["providers"], "feed")]}),
        ),
    ];
    for (tail, references) in cases {
        let source = format!("group {{\n managed {{ filter: name(keyword:managed) }}\n{tail}");
        let fixture = fixture_with(Access::Admin, &[("editable.dae", source.as_str())]).await;
        let expected = references(&fixture.get(GROUPS).await, &fixture.get(PROVIDERS).await);
        let refused = refuse(&fixture, "managed", STATE_CONFLICT).await;
        assert_eq!(
            refused["error"]["message"],
            "Configuration still names this group"
        );
        let details = &refused["error"]["details"];
        assert_eq!(details["routing_fallback"], false);
        assert_eq!(details["written"], false);
        for key in [
            "routing_rules",
            "dns_upstreams",
            "groups",
            "download_routes",
            "providers",
        ] {
            assert_eq!(details.get(key), expected.get(key), "{tail}: {key}");
        }
        assert!(!refused.to_string().contains("example.test"));
        assert!(!refused.to_string().contains("127.0.0.1"));
        fixture.shutdown().await;
    }
}

#[tokio::test]
async fn a_group_declared_twice_is_kept_and_the_conflict_names_its_sources() {
    let source = "group { twice { filter: name(keyword:twice) } }\n";
    let sources = [("editable.dae", source), ("locked.dae", source)];
    let fixture = fixture_with(Access::Admin, &sources).await;
    let details = &refuse(&fixture, "twice", STATE_CONFLICT).await["error"]["details"];
    assert_eq!(details["reason"], "declared_more_than_once");
    assert_eq!(details["sources"], json!(["editable.dae", "locked.dae"]));
    assert_eq!(details["written"], false);
    fixture.shutdown().await;
}

#[tokio::test]
async fn a_group_in_a_read_only_source_is_refused_without_writing() {
    let source = format!("# {SECRET}\ngroup {{ pinned {{ filter: name(keyword:pinned) }} }}\n");
    let fixture = fixture_with(Access::Admin, &[("locked.dae", source.as_str())]).await;
    let details = &refuse(&fixture, "pinned", PERMISSION_DENIED).await["error"]["details"];
    assert_eq!(details["reason"], "listener_secret_in_content");
    assert_eq!(details["written"], false);
    fixture.shutdown().await;
}

#[tokio::test]
async fn group_deletion_without_a_writable_configuration_is_not_supported() {
    let source = "group { managed { filter: name(keyword:managed) } }\n";
    let fixture = fixture_with(Access::Metadata, &[("editable.dae", source)]).await;
    assert_eq!(
        fixture.get("/api/v1/capabilities").await["resources"]["groups"]["can_delete"],
        false
    );
    let refused = refuse(&fixture, "managed", NOT_SUPPORTED).await;
    assert_eq!(refused["error"]["details"]["reason"], "writes_disabled");
    fixture.shutdown().await;
}
