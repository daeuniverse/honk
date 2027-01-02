use super::*;
use crate::{
    control::{ControlCommand, ControlPlane},
    dns::DnsResolver,
    download_route::Via,
    ebpf::mock::MockEbpfBackend,
    native_api::NativeServer,
    routing::Router,
    subscription::{SubscriptionStore, SubscriptionSupervisor},
};
use honk_config::{Config, node::Node};
use honk_outbound::socket_error::{PhysicalSocketError, SocketOsError};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant, SystemTime},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::timeout,
};

const WAIT: Duration = Duration::from_secs(5);
const OLD: &str = "socks5://127.0.0.1:11080#old";
const NEW: &str = "socks5://127.0.0.1:11081#new";
const SOCKET_ERROR: PhysicalSocketError = PhysicalSocketError {
    dialed_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
    os_error: SocketOsError::HostUnreachable,
};
const REFRESH_FAILED: &str = "Provider refresh did not complete successfully.";

mod support;
use support::{Fixture, Origin, operation_frame, respond};

#[tokio::test]
async fn provider_get_is_safe_pure_and_counts_accepted_provenance_not_display_names() {
    let mut origin = Origin::new().await;
    let subscription = origin.subscription();
    let mut disabled = subscription.clone();
    disabled.id = Uuid::new_v4();
    disabled.enabled = false;
    let config = Config {
        subscriptions: vec![subscription.clone(), disabled.clone()],
        ..Default::default()
    };
    let fixture = Fixture::start(config, None, Some(OLD), &mut origin).await;
    let inline = fixture.get("/api/v1/providers/inline").await;
    assert_eq!(inline["refreshing"], false);
    for key in [
        "format",
        "user_agent",
        "update_interval",
        "refresh_operation_id",
    ] {
        assert_eq!(inline.get(key), Some(&Value::Null));
    }
    for _ in 0..3 {
        let list = fixture.get("/api/v1/providers").await;
        let detail = fixture
            .get(&format!("/api/v1/providers/{}", subscription.id))
            .await;
        assert_eq!(detail["node_count"], 1);
        assert_eq!(detail["update_interval"], 0);
        assert_eq!(detail["format"], "uri");
        assert_eq!(
            detail["user_agent"],
            crate::subscription::DEFAULT_SUBSCRIPTION_USER_AGENT
        );
        assert_eq!(detail["status"], "ok");
        assert!(detail["updated_at"].is_string());
        assert_eq!(detail["url_redacted"], subscription.url);
        assert_eq!(detail["name"], subscription.name);
        assert_eq!(
            detail["traffic"],
            json!({
                "upload_bytes": "422986054",
                "download_bytes": "5198408536",
                "total_bytes": "214748364800",
            })
        );
        assert_eq!(detail["expires_at"], "2026-12-08T06:54:09.000Z");
        assert_eq!(
            list["providers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["id"] == detail["id"])
                .unwrap(),
            &detail
        );
        let disabled = fixture
            .get(&format!("/api/v1/providers/{}", disabled.id))
            .await;
        assert_eq!(disabled["node_count"], 0);
        assert_eq!(disabled.get("format"), Some(&Value::Null));
        assert_eq!(disabled["status"], "stale");
        assert!(disabled["updated_at"].is_null() && disabled["last_error"].is_null());
    }
    assert_eq!(
        origin.count.load(Ordering::SeqCst),
        1,
        "GET must never fetch"
    );
    fixture.stop().await;
    origin.stop().await;
}

#[tokio::test]
async fn provider_format_follows_the_body_accepted_by_publication() {
    let mut origin = Origin::new().await;
    let subscription = origin.subscription();
    let id = subscription.id;
    let path = format!("/api/v1/providers/{id}");
    let config = Config {
        subscriptions: vec![subscription],
        ..Default::default()
    };
    let mut fixture = Fixture::start(config, None, Some(OLD), &mut origin).await;
    let mut previous = "uri";
    for (format, body) in [
        (
            "clash",
            "proxies:\n  - {name: c, type: socks5, server: 127.0.0.1, port: 1081}",
        ),
        (
            "sing_box",
            r#"{"outbounds":[{"type":"socks","tag":"s","server":"127.0.0.1","server_port":1082}]}"#,
        ),
        (
            "sip008",
            r#"{"version":1,"servers":[{"remarks":"ss","server":"127.0.0.1","server_port":1083,"method":"aes-128-gcm","password":"test"}]}"#,
        ),
        ("records", "[Proxy]\nr = socks5, 127.0.0.1, 1084\n"),
    ] {
        let operation: Value = fixture.refresh(id, format).await.json().await.unwrap();
        respond(origin.next().await, body).await;
        let merge = timeout(WAIT, fixture.merges.recv()).await.unwrap().unwrap();
        assert_eq!(fixture.get(&path).await["format"], previous);
        fixture.commands.send(merge).await.unwrap();
        let done = fixture.terminal(&operation).await;
        assert_eq!(done["status"], "succeeded", "{done}");
        assert_eq!(done["result"]["format"], format);
        assert_eq!(fixture.get(&path).await["format"], format);
        previous = format;
    }
    fixture.stop().await;
    origin.stop().await;
}

#[tokio::test]
async fn refresh_replays_before_busy_and_success_waits_for_real_runtime_publication() {
    let mut origin = Origin::new().await;
    let subscription = origin.subscription();
    let mut config = Config::default();
    config.subscriptions.push(subscription.clone());
    let mut fixture = Fixture::start(config, None, Some(OLD), &mut origin).await;
    let mut events = fixture.operation_events().await;
    let accepted = fixture.refresh(subscription.id, "same").await;
    assert_eq!(accepted.status(), StatusCode::ACCEPTED);
    let accepted: Value = accepted.json().await.unwrap();
    let path = format!("/api/v1/providers/{}", subscription.id);
    let active = fixture.get(&path).await;
    assert_eq!(active["refreshing"], true);
    assert_eq!(active["refresh_operation_id"], accepted["operation_id"]);
    let socket = origin.next().await;
    let invalid = fixture
        .client
        .post(fixture.url(&format!("/api/v1/providers/{}/refresh", subscription.id)))
        .header("idempotency-key", "same")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        invalid.json::<Value>().await.unwrap()["error"]["code"],
        "invalid_request"
    );
    let replay: Value = fixture
        .refresh(subscription.id, "same")
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(replay["operation_id"], accepted["operation_id"]);
    let conflict = fixture.refresh(subscription.id, "different").await;
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
    let conflict = conflict.json::<Value>().await.unwrap();
    assert_eq!(conflict["error"]["code"], "state_conflict");
    assert_eq!(
        conflict["error"]["details"],
        json!({"operation_id":accepted["operation_id"]})
    );
    // Keep all 32 operation slots occupied; malformed or missing resources still win.
    let operations = &fixture.state.observation.operations;
    let held: Vec<_> = (0..31)
        .map(|index| {
            operations
                .reserve(
                    fixture.state.principal(),
                    "POST",
                    &format!("/capacity/{index}"),
                    None,
                    b"",
                    OperationKind::ProviderRefresh,
                )
                .unwrap()
        })
        .collect();
    for provider in ["not-a-uuid".to_owned(), Uuid::new_v4().to_string()] {
        let response = fixture
            .client
            .post(fixture.url(&format!("/api/v1/providers/{provider}/refresh")))
            .header("idempotency-key", "missing")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            response.json::<Value>().await.unwrap()["error"]["code"],
            "resource_not_found"
        );
    }
    assert_eq!(
        fixture
            .refresh(subscription.id, "new-at-capacity")
            .await
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    let invalid = fixture
        .client
        .post(fixture.url(&format!("/api/v1/providers/{}/refresh", subscription.id)))
        .header("idempotency-key", "invalid-at-capacity")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        invalid.json::<Value>().await.unwrap()["error"]["code"],
        "invalid_request"
    );
    let replay: Value = fixture
        .refresh(subscription.id, "same")
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(replay["operation_id"], accepted["operation_id"]);
    drop(held);
    respond(socket, NEW).await;
    let command = timeout(WAIT, fixture.merges.recv()).await.unwrap().unwrap();
    assert_eq!(
        fixture.get(&path).await["refresh_operation_id"],
        accepted["operation_id"]
    );
    assert_eq!(
        fixture.get(accepted["href"].as_str().unwrap()).await["status"],
        "running"
    );
    assert!(
        fixture
            .state
            .published
            .load()
            .config
            .nodes
            .iter()
            .any(|node| node.name == "old")
    );
    fixture.commands.send(command).await.unwrap();
    let terminal = fixture.terminal(&accepted).await;
    assert_eq!(terminal["status"], "succeeded");
    assert_eq!(terminal["result"]["node_count"], 1);
    assert_eq!(terminal["result"]["update_interval"], 0);
    for provider in [&terminal["result"], &fixture.get(&path).await] {
        assert_eq!(provider["refreshing"], false);
        assert_eq!(provider.get("refresh_operation_id"), Some(&Value::Null));
    }
    for status in ["queued", "running", "succeeded"] {
        operation_frame(&mut events, &accepted, subscription.id, status, |_| {}).await;
    }
    drop(events);
    assert_eq!(terminal["result"]["url_redacted"], subscription.url);
    assert_eq!(terminal["result"]["name"], subscription.name);
    assert!(
        fixture
            .state
            .published
            .load()
            .config
            .nodes
            .iter()
            .any(|node| node.name == "new")
    );
    assert_eq!(origin.count.load(Ordering::SeqCst), 2);
    fixture.stop().await;
    origin.stop().await;
}

#[tokio::test]
async fn downloaded_but_unusable_body_reports_only_the_parse_stage_on_refresh() {
    let mut origin = Origin::new().await;
    let subscription = origin.subscription();
    let config = Config {
        subscriptions: vec![subscription.clone()],
        ..Default::default()
    };
    let fixture = Fixture::start(config, None, Some(OLD), &mut origin).await;
    let path = format!("/api/v1/providers/{}", subscription.id);
    let mut expected = fixture.get(&path).await;
    assert!(expected["updated_at"].is_string());
    assert_eq!(expected["node_count"], 1);
    let mut events = fixture.operation_events().await;
    let accepted = fixture.refresh(subscription.id, "bad-ech").await;
    assert_eq!(accepted.status(), StatusCode::ACCEPTED);
    let accepted: Value = accepted.json().await.unwrap();
    respond(
        origin.next().await,
        "trojan://secret-password@secret-host.test:443?ech=https://secret-resolver.test/secret-path#secret-node",
    )
    .await;
    let operation = fixture.terminal(&accepted).await;
    assert_eq!(operation["status"], "failed");
    assert_eq!(
        operation["error"],
        json!({
            "code": "fetch_failed",
            "message": "The subscription was downloaded, but no usable nodes could be parsed from the response body.",
            "details": {"stage": "parse_failed"}
        })
    );
    let provider = fixture.get(&path).await;
    expected["status"] = json!("stale");
    expected["last_error"] = json!({
        "code":"fetch_failed",
        "message":"Provider loading or runtime publication did not complete successfully.",
        "details":{"stage":"parse_failed", "node":null, "group_id":null}
    });
    assert_eq!(provider, expected);
    assert!(
        fixture
            .state
            .published
            .load()
            .config
            .nodes
            .iter()
            .any(|node| node.name == "old" && node.subscription_id == Some(subscription.id))
    );
    let assert_no_source = |text: &str| {
        for secret in [
            "secret-",
            "private-",
            "credential-path",
            "://",
            "provider-admin-token",
        ] {
            assert!(!text.contains(secret), "unexpected {secret} in {text}");
        }
    };
    assert_no_source(&accepted.to_string());
    assert_no_source(&operation.to_string());
    assert_no_source(&provider["last_error"].to_string());
    let display = provider.to_string();
    assert!(!display.contains("secret-") && !display.contains("private-origin-token"));
    let id = subscription.id;
    for status in ["queued", "running", "failed"] {
        let data = operation_frame(&mut events, &accepted, id, status, assert_no_source).await;
        assert!(data.get("error").is_none());
    }
    drop(events);
    fixture.stop().await;
    origin.stop().await;
}

#[tokio::test]
async fn failed_fetch_and_failed_merge_preserve_previously_accepted_nodes() {
    let mut origin = Origin::new().await;
    let subscription = origin.subscription();
    let mut config = Config::default();
    config.subscriptions.push(subscription.clone());
    config.nodes.push(Node::from_share_link(NEW).unwrap());
    let mut fixture = Fixture::start(config, None, Some(OLD), &mut origin).await;
    let accepted: Value = fixture
        .refresh(subscription.id, "bad-body")
        .await
        .json()
        .await
        .unwrap();
    respond(origin.next().await, "not a subscription").await;
    assert_eq!(fixture.terminal(&accepted).await["status"], "failed");
    let after_fetch = fixture
        .get(&format!("/api/v1/providers/{}", subscription.id))
        .await;
    assert_eq!(after_fetch["status"], "stale");
    assert_eq!(after_fetch["node_count"], 1);
    let accepted: Value = fixture
        .refresh(subscription.id, "bad-merge")
        .await
        .json()
        .await
        .unwrap();
    respond(origin.next().await, NEW).await;
    fixture.publish().await;
    let operation = fixture.terminal(&accepted).await;
    assert_eq!(operation["status"], "failed");
    assert_eq!(operation["error"]["code"], "publication_rejected");
    assert_eq!(
        operation["error"]["details"]["diagnostic_code"],
        "duplicate-node-id"
    );
    assert!(
        fixture
            .state
            .published
            .load()
            .config
            .nodes
            .iter()
            .any(|node| node.name == "old" && node.subscription_id == Some(subscription.id))
    );
    let provider = fixture
        .get(&format!("/api/v1/providers/{}", subscription.id))
        .await;
    assert_eq!(provider["updated_at"], after_fetch["updated_at"]);
    assert_eq!(provider["format"], "uri");
    assert_eq!(provider["last_error"]["code"], "publication_rejected");
    assert_eq!(
        provider["last_error"]["details"],
        json!({"diagnostic_code": "duplicate-node-id"})
    );
    fixture.stop().await;
    origin.stop().await;
}

#[tokio::test]
async fn cache_load_is_stale_until_ack_and_startup_or_periodic_fetch_shares_api_gate() {
    let mut origin = Origin::new().await;
    let mut subscription = origin.subscription();
    subscription.update_interval = 1;
    let directory = tempfile::tempdir().unwrap();
    let store = SubscriptionStore::in_dir(directory.path());
    store
        .store_content(&subscription, OLD.into())
        .await
        .unwrap();
    let mut config = Config::default();
    config.subscriptions.push(subscription.clone());
    let mut fixture = Fixture::start(config, Some(store), None, &mut origin).await;
    let socket = origin.next().await;
    let cached = fixture
        .get(&format!("/api/v1/providers/{}", subscription.id))
        .await;
    assert_eq!(cached["status"], "stale");
    assert_eq!(cached["refreshing"], true);
    assert_eq!(cached.get("refresh_operation_id"), Some(&Value::Null));
    assert_eq!(cached["format"], "uri");
    assert_eq!(cached["node_count"], 1);
    assert!(cached["updated_at"].is_string());
    let conflict = fixture.refresh(subscription.id, "startup-busy").await;
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
    assert_eq!(
        conflict.json::<Value>().await.unwrap()["error"].get("details"),
        Some(&Value::Null)
    );
    respond(socket, NEW).await;
    fixture.publish().await;
    timeout(WAIT, async {
        loop {
            if fixture
                .get(&format!("/api/v1/providers/{}", subscription.id))
                .await["status"]
                == "ok"
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let mut periodic = origin.next().await;
    assert_eq!(
        fixture
            .refresh(subscription.id, "periodic-busy")
            .await
            .status(),
        StatusCode::CONFLICT
    );
    fixture.stop().await;
    assert_eq!(
        timeout(WAIT, periodic.read(&mut [0]))
            .await
            .unwrap()
            .unwrap(),
        0,
        "shutdown must close the actual fetching socket"
    );
    origin.stop().await;
}

#[tokio::test]
async fn removed_provider_late_fetch_is_rejected_and_retained_replay_remains_available() {
    let mut origin = Origin::new().await;
    let subscription = origin.subscription();
    let mut config = Config::default();
    config.subscriptions.push(subscription.clone());
    let mut fixture = Fixture::start(config, None, Some(OLD), &mut origin).await;
    let accepted: Value = fixture
        .refresh(subscription.id, "removed")
        .await
        .json()
        .await
        .unwrap();
    let socket = origin.next().await;
    let mut replacement = fixture.state.published.load().config.as_ref().clone();
    replacement.subscriptions.clear();
    fixture.reload(replacement).await;
    respond(socket, NEW).await;
    fixture.publish().await;
    let operation = fixture.terminal(&accepted).await;
    assert_eq!(operation["status"], "failed");
    assert_eq!(operation["error"]["code"], "provider_replaced");
    assert_eq!(operation["error"].get("details"), Some(&Value::Null));
    assert!(
        fixture
            .state
            .published
            .load()
            .config
            .nodes
            .iter()
            .all(|node| node.subscription_id != Some(subscription.id))
    );
    let replay = fixture.refresh(subscription.id, "removed").await;
    assert_eq!(replay.status(), StatusCode::ACCEPTED);
    assert_eq!(
        replay.json::<Value>().await.unwrap()["operation_id"],
        accepted["operation_id"]
    );
    fixture.stop().await;
    origin.stop().await;
}

#[tokio::test]
async fn disconnected_refresh_keeps_daemon_owned_fetch_and_merge_until_completion() {
    let mut origin = Origin::new().await;
    let subscription = origin.subscription();
    let mut config = Config::default();
    config.subscriptions.push(subscription.clone());
    let mut fixture = Fixture::start(config, None, Some(OLD), &mut origin).await;
    let mut caller = TcpStream::connect(fixture.address).await.unwrap();
    caller.write_all(format!("POST /api/v1/providers/{}/refresh HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer provider-admin-token\r\nIdempotency-Key: lost-response\r\nContent-Length: 0\r\n\r\n", subscription.id, fixture.address).as_bytes()).await.unwrap();
    let socket = origin.next().await;
    drop(caller);
    respond(socket, NEW).await;
    fixture.publish().await;
    let replay: Value = fixture
        .refresh(subscription.id, "lost-response")
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(fixture.terminal(&replay).await["status"], "succeeded");
    assert_eq!(origin.count.load(Ordering::SeqCst), 2);
    fixture.stop().await;
    origin.stop().await;
}

#[tokio::test]
async fn rejected_http_status_reaches_provider_list_and_refresh_without_private_values() {
    let mut origin = Origin::new().await;
    let sub = origin.subscription();
    let config = Config {
        subscriptions: vec![sub.clone()],
        ..Default::default()
    };
    let fixture = Fixture::start(config, None, Some(OLD), &mut origin).await;
    for (status, stage) in [
        (403, "http_status_rejected"),
        (404, "http_not_found"),
        (503, "http_status_rejected"),
    ] {
        let accepted = fixture
            .refresh(sub.id, &status.to_string())
            .await
            .json()
            .await
            .unwrap();
        let response =
            format!("HTTP/1.1 {status} private-reason\r\nContent-Length: 12\r\n\r\nprivate-body");
        origin
            .next()
            .await
            .write_all(response.as_bytes())
            .await
            .unwrap();
        let operation = fixture.terminal(&accepted).await;
        assert_eq!(operation["status"], "failed");
        assert_eq!(
            operation["error"]["details"],
            json!({"stage":stage, "http_status":status})
        );
        assert_eq!(operation["error"]["message"], REFRESH_FAILED);
        let list = fixture.get("/api/v1/providers").await;
        let row = list["providers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == sub.id.to_string())
            .unwrap();
        assert_eq!(row["status"], "stale");
        assert_eq!(
            row["last_error"]["details"],
            json!({
                "stage":stage, "http_status":status, "node":null, "group_id":null
            })
        );
        for error in [&row["last_error"], &operation["error"]] {
            assert_eq!(error["code"], "fetch_failed");
            let text = error.to_string();
            assert!(
                !text.contains("private-")
                    && !text.contains("credential-path")
                    && !text.contains("http://")
            );
        }
    }
    fixture.stop().await;
    origin.stop().await;
}

#[tokio::test]
async fn failed_initial_fetch_is_error_without_fabricated_success_time() {
    let mut origin = Origin::new().await;
    let subscription = origin.subscription();
    let mut config = Config::default();
    config.subscriptions.push(subscription.clone());
    let fixture = Fixture::start(config, None, Some("invalid body"), &mut origin).await;
    let provider = fixture
        .get(&format!("/api/v1/providers/{}", subscription.id))
        .await;
    assert_eq!(provider["status"], "error");
    assert_eq!(provider.get("format"), Some(&Value::Null));
    assert_eq!(provider["node_count"], 0);
    assert!(provider["updated_at"].is_null());
    assert_eq!(provider["last_error"]["code"], "fetch_failed");
    assert_eq!(
        provider["last_error"]["details"],
        json!({"stage": "parse_failed", "node": null, "group_id": null})
    );
    fixture.stop().await;
    origin.stop().await;
}

#[tokio::test]
async fn same_uuid_replacement_cannot_publish_old_fetch_or_borrow_new_authorization() {
    let mut origin = Origin::new().await;
    let mut replacement_origin = Origin::new().await;
    let subscription = origin.subscription();
    let mut config = Config::default();
    config.subscriptions.push(subscription.clone());
    let mut fixture = Fixture::start(config, None, Some(OLD), &mut origin).await;
    let accepted: Value = fixture
        .refresh(subscription.id, "old-incarnation")
        .await
        .json()
        .await
        .unwrap();
    let socket = origin.next().await;
    let mut replacement = fixture.state.published.load().config.as_ref().clone();
    replacement.subscriptions[0].url = replacement_origin.subscription().url;
    fixture.reload(replacement).await;
    let conflict = fixture.refresh(subscription.id, "new-spec").await;
    assert_eq!(conflict.status(), StatusCode::CONFLICT);
    assert_eq!(
        conflict.json::<Value>().await.unwrap()["error"].get("details"),
        Some(&Value::Null)
    );
    assert_eq!(
        fixture
            .get(&format!("/api/v1/providers/{}", subscription.id))
            .await["refreshing"],
        false
    );
    respond(socket, NEW).await;
    fixture.publish().await;
    assert_eq!(fixture.terminal(&accepted).await["status"], "failed");
    assert!(
        fixture
            .state
            .published
            .load()
            .config
            .nodes
            .iter()
            .all(|node| node.name != "new")
    );
    respond(
        replacement_origin.next().await,
        "socks5://127.0.0.1:11082#replacement",
    )
    .await;
    fixture.publish().await;
    timeout(WAIT, async {
        loop {
            if fixture
                .state
                .published
                .load()
                .config
                .nodes
                .iter()
                .any(|node| node.name == "replacement")
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    fixture.stop().await;
    origin.stop().await;
    replacement_origin.stop().await;
}

#[tokio::test]
async fn provider_snapshot_is_immutable_and_unknown_cursor_is_expired() {
    let mut origin = Origin::new().await;
    let mut config = Config::default();
    for _ in 0..3 {
        let mut provider = origin.subscription();
        provider.enabled = false;
        config.subscriptions.push(provider);
    }
    let fixture = Fixture::start(config, None, None, &mut origin).await;
    let first = fixture.get("/api/v1/providers?limit=1").await;
    assert_eq!(first["providers"][0]["id"], "inline");
    let cursor = first["next_cursor"].as_str().unwrap();
    let wider = fixture.get("/api/v1/providers?limit=2").await;
    let all = fixture.get("/api/v1/providers").await;
    let wider_cursor = wider["next_cursor"].as_str().unwrap();
    let (snapshot, _) = wider_cursor.split_once(':').unwrap();
    for (cursor, limit, status) in [
        (format!("{snapshot}:1"), 2, StatusCode::GONE),
        (format!("{snapshot}:02"), 2, StatusCode::GONE),
        (format!("{snapshot}:+2"), 2, StatusCode::GONE),
        (
            format!("{}:2", snapshot.replace('-', "")),
            2,
            StatusCode::GONE,
        ),
        (format!("{snapshot}:1"), 1, StatusCode::BAD_REQUEST),
        (format!("{snapshot}:4"), 1, StatusCode::GONE),
    ] {
        let mut url = url::Url::parse(&fixture.url("/api/v1/providers")).unwrap();
        url.query_pairs_mut()
            .extend_pairs([("limit", limit.to_string()), ("cursor", cursor)]);
        let response = fixture.client.get(url).send().await.unwrap();
        assert_eq!(response.status(), status);
        assert_eq!(
            response.json::<Value>().await.unwrap()["error"]["code"],
            if status == StatusCode::GONE {
                "snapshot_expired"
            } else {
                "invalid_request"
            }
        );
    }
    let resumed = fixture
        .get(&format!("/api/v1/providers?limit=2&cursor={wider_cursor}"))
        .await;
    assert_eq!(
        resumed["providers"],
        json!(&all["providers"].as_array().unwrap()[2..])
    );
    let mut changed = fixture.state.published.load().config.as_ref().clone();
    changed.subscriptions.clear();
    fixture
        .state
        .published
        .update_for_test(|g| g.config = Arc::new(changed));
    let mut rest = Vec::new();
    let mut next = cursor.to_owned();
    loop {
        let page = fixture
            .get(&format!("/api/v1/providers?limit=1&cursor={next}"))
            .await;
        rest.extend(page["providers"].as_array().unwrap().iter().cloned());
        match page["next_cursor"].as_str() {
            Some(cursor) => next = cursor.to_owned(),
            None => break,
        }
    }
    assert_eq!(rest.len(), 3);
    assert!(
        rest.iter()
            .all(|row| row["id"] != first["providers"][0]["id"])
    );
    assert_eq!(origin.count.load(Ordering::SeqCst), 0);
    for (query, status) in [
        (format!("limit=2&cursor={cursor}"), StatusCode::BAD_REQUEST),
        (format!("cursor={}:1", Uuid::new_v4()), StatusCode::GONE),
        ("cursor=bad".to_owned(), StatusCode::GONE),
    ] {
        let response = fixture
            .client
            .get(fixture.url(&format!("/api/v1/providers?{query}")))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), status);
    }
    fixture.stop().await;
    origin.stop().await;
}

#[tokio::test]
async fn provider_snapshot_over_budget_is_retryable_snapshot_unavailable() {
    let api = ProviderApi::new();
    let snapshot = Snapshot {
        instance: "instance".into(),
        rows: vec![Provider::inline(0), Provider::inline(0)],
        bytes: MAX_SNAPSHOT_BYTES + 1,
    };
    let id = RequestId("request-providers".into());
    let response = api
        .snapshots
        .first(snapshot, 1, &id)
        .unwrap_err()
        .into_response();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.headers()["retry-after"], "1");
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["error"]["code"], "snapshot_unavailable");
    assert_eq!(body["request_id"], "request-providers");
}

#[test]
fn provider_debug_omits_full_url() {
    let subscription = Subscription {
        name: "configured-provider".into(),
        url: format!(
            "https://example.test/{}?token=url-sentinel",
            "p".repeat(4096)
        ),
        ..Default::default()
    };
    let row = Provider::observed(&subscription, ProviderLoad::default(), 0, |_| None);
    assert_eq!(row.url_redacted.as_deref(), Some(subscription.url.as_str()));
    assert!(!format!("{row:?}").contains("url-sentinel"));
}

#[test]
fn provider_projection_masks_only_listener_values_in_names_and_urls() {
    let mut config = Config::default();
    config.experimental.native_api.secret = "native-listener-token".into();
    config.experimental.clash_api.secret = "clash-listener-token".into();
    let subscription = Subscription {
        name: "provider-native-listener-token".into(),
        url: "https://user:password@example.test/path?token=clash-listener-token#fragment".into(),
        ..Default::default()
    };
    let id = subscription.id;
    config.subscriptions.push(subscription);
    let value = provider_value(&config, None, id, None, |_| None).unwrap();
    assert_eq!(value["name"], "provider-<redacted>");
    assert_eq!(
        value["url_redacted"],
        "https://user:password@example.test/path?token=<redacted>#fragment"
    );
}

#[test]
fn provider_rows_report_the_download_route_like_geodata() {
    let mut config = Config::default();
    for (name, detour) in [
        ("routed", ""),
        ("direct", "direct"),
        ("grouped", "proxy"),
        ("gone", "removed"),
    ] {
        config.subscriptions.push(Subscription {
            name: name.into(),
            url: "https://example.test/sub".into(),
            download_detour: detour.into(),
            ..Default::default()
        });
    }
    let group_id = |name: &str| (name == "proxy").then(|| "group-proxy".to_owned());
    let routes: Vec<_> = config
        .subscriptions
        .iter()
        .map(|subscription| {
            provider_value(&config, None, subscription.id, None, group_id).unwrap()["download"]
                .clone()
        })
        .collect();
    assert_eq!(
        routes,
        [
            json!({"route": "routing", "group_id": null}),
            json!({"route": "direct", "group_id": null}),
            json!({"route": "group", "group_id": "group-proxy"}),
            json!({"route": "group", "group_id": null}),
        ]
    );
    assert_eq!(
        serde_json::to_value(Provider::inline(0)).unwrap()["download"],
        Value::Null
    );
}

/// A provider whose last fetch failed as `fetch`.
fn failed_fetch(config: &Config, fetch: Option<FetchFailure>) -> Value {
    let subscription = Subscription {
        name: "p".into(),
        url: "https://example.test/sub".into(),
        ..Default::default()
    };
    let load = ProviderLoad {
        error: Some("fetch_failed"),
        fetch,
        ..Default::default()
    };
    let group_id = |name: &str| (name == "proxy").then(|| "group-proxy".to_owned());
    serde_json::to_value(
        Provider::observed(&subscription, load, 0, group_id)
            .mask_listener_secrets(&super::super::secrets::ListenerSecrets::from_config(config)),
    )
    .unwrap()
}

#[test]
fn snapshot_charges_provider_source_id_and_digest_storage() {
    let mut provider = Provider::inline(0);
    let before = provider.retained_bytes();
    let span = honk_config::parser::source_edit::SourceSpan {
        start_line: 1,
        start_column: 1,
        end_line: 1,
        end_column: 2,
    };
    provider.source = Some(ProviderSource {
        declaration: super::super::config::DeclarationSource {
            source_id: String::from("source"),
            content_sha256: "0".repeat(64),
            span,
        },
        ua_span: None,
    });
    assert_eq!(provider.retained_bytes() - before, 6 + 64);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn download_through_environment_proxy_reports_only_its_physical_ip() {
    const CHILD: &str = "HONK_PROVIDER_SOCKET_ERROR_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "native_api::providers::tests::download_through_environment_proxy_reports_only_its_physical_ip", "--nocapture"])
            .env(CHILD, "1").env("HTTP_PROXY", "http://255.255.255.255:43219")
            .env_remove("http_proxy").env_remove("NO_PROXY").env_remove("no_proxy").output().unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let subscription = Subscription {
        name: "provider".into(),
        url: "http://origin.invalid/secret-token".into(),
        download_detour: "direct".into(),
        ..Default::default()
    };
    let err = crate::subscription::SubscriptionManager::new()
        .unwrap()
        .fetch(&subscription)
        .await
        .unwrap_err();
    let fetch = crate::subscription::failure_stage(&err).unwrap();
    let row = failed_fetch(&Config::default(), Some(fetch));
    assert_eq!(
        row["last_error"]["details"],
        json!({"stage":"connection_failed","node":null,"group_id":null,"socket_error":{"dialed_ip":"255.255.255.255","os_error":"network_unreachable"}})
    );
}

async fn failed_refresh(code: &'static str, load: ProviderLoad) -> Value {
    let state = crate::native_api::tests::state().await;
    let operations = &state.observation.operations;
    let subscription = Subscription {
        url: "https://secret.invalid/token".into(),
        ..Default::default()
    };
    let reservation = operations
        .reserve(
            state.principal(),
            "POST",
            "/api/v1/providers/test/refresh",
            None,
            b"",
            OperationKind::ProviderRefresh,
        )
        .unwrap();
    let id = reservation.id.clone();
    let operation = Box::new(RefreshOperation {
        reservation,
        operations: Arc::clone(operations),
        instance: state.instance_id.clone(),
        display_name: subscription.name.clone(),
        display_url: subscription.url.clone(),
        display_user_agent: None,
        display_download: None,
    });
    operation.accept(subscription.id);
    operation.running();
    operation.finish(&subscription, load, Err(code));
    let response = operations.get(&id).unwrap();
    let body: Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 65536)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body["status"], "failed");
    assert!(!body.to_string().contains("secret.invalid"));
    body
}

#[tokio::test]
async fn refused_redirect_reports_its_stage_on_the_provider_and_refresh_operation() {
    let failure = FetchFailure {
        stage: "redirect_downgrade",
        http_status: None,
        via: None,
        socket_error: None,
    };
    let provider = failed_fetch(&Config::default(), Some(failure.clone()));
    assert_eq!(provider["last_error"]["code"], "fetch_failed");
    assert_eq!(
        provider["last_error"]["details"],
        json!({"stage":"redirect_downgrade", "node":null, "group_id":null})
    );
    let body = failed_refresh(
        "fetch_failed",
        ProviderLoad {
            error: Some("fetch_failed"),
            fetch: Some(failure),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(body["error"]["message"], REFRESH_FAILED);
    assert_eq!(body["error"]["code"], "fetch_failed");
    assert_eq!(
        body["error"]["details"],
        json!({"stage":"redirect_downgrade"})
    );
}

#[tokio::test]
async fn refresh_ignores_previous_fetch_details_when_stopped_or_replaced() {
    for (stage, http_status, socket_error) in [
        ("parse_failed", None, None),
        ("http_status_rejected", Some(503), None),
        ("redirect_downgrade", None, None),
        ("connection_failed", None, Some(SOCKET_ERROR)),
    ] {
        let previous = ProviderLoad {
            error: Some("fetch_failed"),
            fetch: Some(FetchFailure {
                stage,
                http_status,
                socket_error,
                via: None,
            }),
            ..Default::default()
        };
        for code in ["supervisor_stopped", "provider_replaced"] {
            let operation = failed_refresh(code, previous.clone()).await;
            assert_eq!(
                operation["error"],
                json!({"code":code, "details":null, "message":REFRESH_FAILED}),
                "{code} after {stage}"
            );
        }
    }
}

#[tokio::test]
async fn refresh_keeps_unclassified_route_and_socket_errors_distinct() {
    for (code, message) in [
        ("fetch_failed", REFRESH_FAILED),
        (
            "route_unavailable",
            "The subscription's download route has no usable node yet, so it cannot carry the download. Set route to direct for this subscription.",
        ),
    ] {
        let body = failed_refresh(
            code,
            ProviderLoad {
                error: Some(code),
                ..Default::default()
            },
        )
        .await;
        assert_eq!(
            body["error"],
            json!({"code":code, "message":message, "details":null})
        );
    }
    let connection_failed = |socket_error| ProviderLoad {
        error: Some("fetch_failed"),
        fetch: Some(FetchFailure {
            stage: "connection_failed",
            http_status: None,
            via: Some(Via {
                node: "secret-node".into(),
                group: Some("secret-group".into()),
            }),
            socket_error,
        }),
        ..Default::default()
    };
    let body = failed_refresh("fetch_failed", connection_failed(None)).await;
    assert_eq!(
        body["error"],
        json!({"code":"fetch_failed", "message":REFRESH_FAILED, "details":null})
    );
    let body = failed_refresh("fetch_failed", connection_failed(Some(SOCKET_ERROR))).await;
    assert_eq!(
        body["error"],
        json!({
            "code":"fetch_failed", "message":REFRESH_FAILED,
            "details":{"stage":"connection_failed", "socket_error":{"dialed_ip":"192.0.2.1", "os_error":"host_unreachable"}}
        })
    );
}

#[test]
fn a_failed_fetch_names_its_stage_node_and_group_without_changing_the_code() {
    let config = Config::default();
    let through = |node: &str, group: Option<&str>| FetchFailure {
        stage: "connection_failed",
        http_status: None,
        socket_error: None,
        via: Some(Via {
            node: node.into(),
            group: group.map(str::to_owned),
        }),
    };
    let row = failed_fetch(&config, Some(through("hk-1", Some("proxy"))));
    assert_eq!(row["last_error"]["code"], "fetch_failed");
    assert_eq!(
        row["last_error"]["details"],
        json!({"stage": "connection_failed", "node": "hk-1", "group_id": "group-proxy"})
    );
    // A group the catalog does not know, and a node chosen without a group.
    for group in [Some("gone"), None] {
        let row = failed_fetch(&config, Some(through("hk-1", group)));
        assert_eq!(
            row["last_error"]["details"],
            json!({"stage": "connection_failed", "node": "hk-1", "group_id": null})
        );
    }
    let direct = FetchFailure {
        stage: "download_timeout",
        http_status: None,
        socket_error: None,
        via: None,
    };
    assert_eq!(
        failed_fetch(&config, Some(direct))["last_error"]["details"],
        json!({"stage": "download_timeout", "node": null, "group_id": null})
    );
    let parse = FetchFailure {
        stage: "parse_failed",
        http_status: None,
        socket_error: None,
        via: None,
    };
    assert_eq!(
        failed_fetch(&config, Some(parse))["last_error"]["details"]["stage"],
        "parse_failed"
    );
    // A failure that names no stage reports none.
    assert_eq!(
        failed_fetch(&config, None)["last_error"]["details"],
        Value::Null
    );
}

#[test]
fn a_failed_fetch_masks_listener_values_in_the_node_name() {
    let mut config = Config::default();
    config.experimental.native_api.secret = "native-listener-token".into();
    let fetch = FetchFailure {
        stage: "connection_failed",
        http_status: None,
        socket_error: None,
        via: Some(Via {
            node: "node-native-listener-token".into(),
            group: None,
        }),
    };
    let row = failed_fetch(&config, Some(fetch));
    assert_eq!(row["last_error"]["details"]["node"], "node-<redacted>");
    assert!(!row.to_string().contains("native-listener-token"));
}

#[tokio::test]
async fn refresh_results_keep_full_urls_except_listener_values() {
    let mut origin = Origin::new().await;
    let mut subscription = origin.subscription();
    subscription.name.push_str("-provider-admin-token");
    subscription.user_agent = Some("client/provider-admin-token".into());
    let mut config = Config::default();
    config.experimental.clash_api.secret = "private-query".into();
    config.subscriptions.push(subscription.clone());
    let mut fixture = Fixture::start(config, None, Some(OLD), &mut origin).await;
    let expected_url = subscription.url.replace("private-query", "<redacted>");
    let expected_name = subscription
        .name
        .replace("provider-admin-token", "<redacted>");
    let before = fixture
        .get(&format!("/api/v1/providers/{}", subscription.id))
        .await;
    assert_eq!(before["url_redacted"], expected_url);
    assert_eq!(before["name"], expected_name);
    assert_eq!(before["user_agent"], "client/<redacted>");
    let accepted: Value = fixture
        .refresh(subscription.id, "masked-refresh")
        .await
        .json()
        .await
        .unwrap();
    respond(origin.next().await, NEW).await;
    fixture.publish().await;
    let terminal = fixture.terminal(&accepted).await;
    assert_eq!(terminal["status"], "succeeded");
    assert_eq!(terminal["result"]["id"], subscription.id.to_string());
    assert_eq!(terminal["result"]["url_redacted"], expected_url);
    assert_eq!(terminal["result"]["name"], expected_name);
    assert_eq!(terminal["result"]["user_agent"], "client/<redacted>");
    fixture.stop().await;
    origin.stop().await;
}

#[tokio::test]
async fn refresh_without_subscription_owner_is_unsupported_not_retryable() {
    let state = crate::native_api::tests::state().await;
    let subscription = Subscription {
        url: "http://127.0.0.1:9/provider".into(),
        ..Default::default()
    };
    state.published.update_for_test(|g| {
        Arc::make_mut(&mut g.config)
            .subscriptions
            .push(subscription.clone())
    });
    let request = Request::post(format!("/api/v1/providers/{}/refresh", subscription.id))
        .body(axum::body::Body::empty())
        .unwrap();
    let response = refresh(
        &state,
        &subscription.id.to_string(),
        request,
        &RequestId("test".into()),
    )
    .await
    .unwrap_err()
    .into_response();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    assert!(response.headers().get("retry-after").is_none());
}

#[tokio::test]
async fn degraded_refresh_reports_userspace_commit_without_a_kernel_generation() {
    let state = crate::native_api::tests::state().await;
    let operations = Arc::clone(&state.observation.operations);
    let subscription = Subscription::default();
    let reservation = operations
        .reserve(
            state.principal(),
            "POST",
            "/api/v1/providers/test/refresh",
            None,
            b"",
            OperationKind::ProviderRefresh,
        )
        .unwrap();
    let id = reservation.id.clone();
    let operation = Box::new(RefreshOperation {
        reservation,
        operations: Arc::clone(&operations),
        instance: state.instance_id.clone(),
        display_name: "provider".into(),
        display_url: "https://example.test/sub".into(),
        display_user_agent: None,
        display_download: None,
    });
    operation.accept(subscription.id);
    operation.running();
    operation.finish(
        &subscription,
        ProviderLoad::default(),
        Ok(SubscriptionMergeReply {
            outcome: ReloadOutcome::CommittedDegraded { generation: 7 },
            node_count: 1,
            authorized: Vec::new(),
            rejection: None,
        }),
    );
    let response = operations.get(&id).unwrap();
    let body: Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 65536)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body["status"], "failed");
    assert_eq!(body["error"]["code"], "publication_degraded");
    assert_eq!(
        body["error"]["details"],
        json!({
            "committed": true,
            "active_generation_id": format!("{}:7", state.instance_id),
            "datapath_generation_id": null,
        })
    );
}

#[tokio::test]
async fn refresh_publishes_configured_xhttp_transport_in_node_catalog() {
    let mut origin = Origin::new().await;
    let subscription = origin.subscription();
    let config = Config {
        subscriptions: vec![subscription.clone()],
        ..Default::default()
    };
    let mut fixture = Fixture::start(config, None, Some(OLD), &mut origin).await;
    let accepted: Value = fixture
        .refresh(subscription.id, "xhttp")
        .await
        .json()
        .await
        .unwrap();
    respond(origin.next().await,
        "vless://b831381d-6324-4d53-ad4f-8cda48b30811@127.0.0.1:443?type=splithttp&security=tls&path=%2Fprivate-path#refreshed",
    ).await;
    let command = timeout(WAIT, fixture.merges.recv()).await.unwrap().unwrap();
    let before = fixture.get("/api/v1/nodes").await;
    let old = before["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == "old")
        .unwrap();
    assert_eq!(old.get("stream_transport"), Some(&Value::Null));
    fixture.commands.send(command).await.unwrap();
    assert_eq!(fixture.terminal(&accepted).await["status"], "succeeded");
    let after = fixture.get("/api/v1/nodes").await;
    let row = after["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == "refreshed")
        .unwrap();
    assert_eq!(row["protocol"], "vless");
    assert_eq!(row["stream_transport"], "xhttp");
    assert_eq!(row["provider_id"], subscription.id.to_string());
    assert!(
        !after["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["id"] == old["id"])
    );
    assert!(!row.to_string().contains("private-path"));
    fixture.stop().await;
    origin.stop().await;
}

#[test]
fn retained_bytes_charge_the_owned_route_and_error_json() {
    let bare = Provider::inline(0);
    let mut owned = bare.clone();
    let operation = Uuid::new_v4().to_string();
    let capacity = operation.capacity();
    owned.refresh_operation_id = Some(operation);
    assert_eq!(owned.retained_bytes(), bare.retained_bytes() + capacity);
    owned.user_agent = Some("u".repeat(80));
    owned.download = Some(json!({"route": "group", "group_id": "g".repeat(64)}));
    owned.last_error = Some(ProviderError {
        code: "rejected",
        message: "rejected",
        details: Some(json!({"diagnostic_code": "d".repeat(100)})),
    });
    assert!(owned.retained_bytes() >= bare.retained_bytes() + 80 + 64 + 100);
}
