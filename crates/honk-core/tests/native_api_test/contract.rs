//! Checks every `/api` response the suite receives against the OpenAPI
//! contract below, so handler drift fails CI.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};

use jsonschema::{Draft, Registry, Validator};
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue, TRANSFER_ENCODING};
use reqwest::{Client, IntoUrl, Method, RequestBuilder, Response, Url};
use serde_json::Value;

// Derived from api-standardize e6b0dbab5599689d965bc18a71be67c809d99d0f via
// doona contract/api-standardize/openapi.yaml, with local extensions including
// read_only_reason, provider HTTP status, geodata cron schedules, Score detail, group TCP/UDP affinity,
// full-detail connection src_mac with a shared mac filter, bare TUN TCP admission,
// static preview fields and bounded node batches with per-attempt timeouts, group expansion errors
// and configuration section edits.
// Local fixture SHA-256: 253c0830afb080be8d0c39841149a4ce6dad5904ec5361b7c7b9bf010d0f35d7.
const CONTRACT: &str = include_str!("../fixtures/native_api_openapi.yaml");
const CONTRACT_URL: &str = "https://contract.honk.invalid/openapi.json";

/// Responses honk sends that the contract does not describe yet, awaiting an
/// owner decision: (method, path template or raw path, status, reason).
const KNOWN_DRIFT: &[(&str, &str, u16, &str)] = &[];

/// Values the contract rejects inside otherwise conforming responses, awaiting
/// an owner decision: (label, instance path, reason).
const KNOWN_VALUE_DRIFT: &[(&str, &str, &str)] = &[];

static DOCUMENT: LazyLock<Value> = LazyLock::new(|| serde_yaml::from_str(CONTRACT).unwrap());

static REGISTRY: LazyLock<Registry<'static>> = LazyLock::new(|| {
    Registry::new()
        .add(CONTRACT_URL, DOCUMENT.clone())
        .unwrap()
        .prepare()
        .unwrap()
});

static VALIDATORS: LazyLock<Mutex<HashMap<String, Arc<Validator>>>> = LazyLock::new(Mutex::default);

/// `TestApp`'s client: identical to reqwest's, except that `send` checks the response.
pub(super) struct ContractClient(pub(super) Client);

impl ContractClient {
    pub(super) fn get(&self, url: impl IntoUrl) -> ContractRequest {
        ContractRequest(self.0.get(url))
    }

    pub(super) fn head(&self, url: impl IntoUrl) -> ContractRequest {
        ContractRequest(self.0.head(url))
    }

    pub(super) fn post(&self, url: impl IntoUrl) -> ContractRequest {
        ContractRequest(self.0.post(url))
    }

    pub(super) fn patch(&self, url: impl IntoUrl) -> ContractRequest {
        ContractRequest(self.0.patch(url))
    }

    pub(super) fn request(&self, method: Method, url: impl IntoUrl) -> ContractRequest {
        ContractRequest(self.0.request(method, url))
    }
}

pub(super) struct ContractRequest(RequestBuilder);

impl ContractRequest {
    pub(super) fn header<K, V>(self, key: K, value: V) -> Self
    where
        HeaderName: TryFrom<K>,
        <HeaderName as TryFrom<K>>::Error: Into<http::Error>,
        HeaderValue: TryFrom<V>,
        <HeaderValue as TryFrom<V>>::Error: Into<http::Error>,
    {
        Self(self.0.header(key, value))
    }

    pub(super) fn bearer_auth(self, token: impl std::fmt::Display) -> Self {
        Self(self.0.bearer_auth(token))
    }

    pub(super) fn body(self, body: impl Into<reqwest::Body>) -> Self {
        Self(self.0.body(body))
    }

    pub(super) fn json(self, json: &(impl serde::Serialize + ?Sized)) -> Self {
        Self(self.0.json(json))
    }

    pub(super) fn timeout(self, timeout: std::time::Duration) -> Self {
        Self(self.0.timeout(timeout))
    }

    pub(super) async fn send(self) -> reqwest::Result<Response> {
        let (client, request) = self.0.build_split();
        let request = request?;
        let (method, url) = (request.method().clone(), request.url().clone());
        let response = client.execute(request).await?;
        Ok(check(&method, &url, response).await)
    }
}

async fn check(method: &Method, url: &Url, response: Response) -> Response {
    let status = response.status();
    let Some((label, schema)) = inspect(method, url.path(), status.as_u16(), response.headers())
    else {
        return response;
    };
    let version = response.version();
    let headers = response.headers().clone();
    let bytes = response.bytes().await.unwrap();
    check_json(&label, &schema, &bytes);
    let mut rebuilt = http::Response::builder().status(status).version(version);
    *rebuilt.headers_mut().unwrap() = headers;
    Response::from(rebuilt.body(bytes).unwrap())
}

/// Checks a response read off a raw socket: `target` is the request target as
/// sent and `head` the status line and headers as received.
pub(super) fn check_raw(method: Method, target: &str, head: &str, body: &[u8]) {
    let target = match target.strip_prefix("http://") {
        Some(rest) => rest.find('/').map_or("/", |start| &rest[start..]),
        None => target,
    };
    let path = target.split('?').next().unwrap();
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap().split_whitespace().nth(1).unwrap();
    let mut headers = HeaderMap::new();
    for line in lines {
        let (name, value) = line.split_once(':').unwrap();
        headers.append(
            HeaderName::try_from(name.trim()).unwrap(),
            HeaderValue::try_from(value.trim()).unwrap(),
        );
    }
    let Some((label, schema)) = inspect(&method, path, status.parse().unwrap(), &headers) else {
        return;
    };
    let chunked = headers
        .get(TRANSFER_ENCODING)
        .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"chunked"));
    if chunked {
        check_json(&label, &schema, &dechunk(body));
    } else {
        check_json(&label, &schema, body);
    }
}

fn dechunk(mut body: &[u8]) -> Vec<u8> {
    let mut decoded = Vec::new();
    loop {
        let end = body.windows(2).position(|part| part == b"\r\n").unwrap();
        let size = std::str::from_utf8(&body[..end]).unwrap();
        let size = usize::from_str_radix(size.split(';').next().unwrap().trim(), 16).unwrap();
        body = &body[end + 2..];
        if size == 0 {
            return decoded;
        }
        decoded.extend_from_slice(&body[..size]);
        body = &body[size + 2..];
    }
}

/// Checks one server-sent event's data against the schema its event name selects.
pub(super) fn check_event(url: &Url, kind: &str, data: &Value) {
    let path = url.path();
    let template = template_for(path).unwrap_or(path);
    let label = format!("GET {template} event {kind}");
    let schema = DOCUMENT
        .pointer(&format!(
            "/paths/{}/get/responses/200/content/text~1event-stream/x-event-data-schemas/{}",
            escape(template),
            escape(kind)
        ))
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("contract: {label}: event is not documented"));
    check_value(&label, schema.strip_prefix('#').unwrap(), data);
}

/// Checks the status and headers, returning the label and the schema pointer
/// the JSON body still has to match, if any.
fn inspect(
    method: &Method,
    path: &str,
    status: u16,
    headers: &HeaderMap,
) -> Option<(String, String)> {
    // CORS preflight is transport negotiation, not a contract operation.
    if (path != "/api" && !path.starts_with("/api/")) || method == Method::OPTIONS {
        return None;
    }
    let media_type = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.split(';').next().unwrap().trim().to_ascii_lowercase());
    // HEAD answers as GET does, without the body.
    let lookup = if method == Method::HEAD {
        "get".to_owned()
    } else {
        method.as_str().to_ascii_lowercase()
    };
    let template = template_for(path);
    let label = format!("{method} {} {status}", template.unwrap_or(path));
    if KNOWN_DRIFT
        .iter()
        .any(|&(m, t, s, _)| m == method.as_str() && t == template.unwrap_or(path) && s == status)
    {
        return None;
    }
    let operation = template
        .map(|template| format!("/paths/{}/{lookup}", escape(template)))
        .filter(|pointer| DOCUMENT.pointer(pointer).is_some());
    let Some(operation) = operation else {
        // Outside the contract only the shared error envelope is acceptable.
        assert!(
            status >= 400 && media_type.as_deref() == Some("application/json"),
            "contract: {label}: operation is not in the contract"
        );
        return (method != Method::HEAD)
            .then(|| (label, "/components/schemas/ErrorResponse".to_owned()));
    };
    let responses = DOCUMENT.pointer(&format!("{operation}/responses")).unwrap();
    let key = [
        status.to_string(),
        format!("{}XX", status / 100),
        "default".into(),
    ]
    .into_iter()
    .find(|key| responses.get(key).is_some())
    .unwrap_or_else(|| panic!("contract: {label}: status is not documented"));
    let pointer = resolve(format!("{operation}/responses/{key}"));
    let declared = DOCUMENT.pointer(&pointer).unwrap();
    for name in declared["headers"]
        .as_object()
        .into_iter()
        .flat_map(|map| map.keys())
    {
        let header = resolve(format!("{pointer}/headers/{}", escape(name)));
        let values = headers.get_all(name);
        assert!(
            DOCUMENT.pointer(&header).unwrap()["required"] != Value::Bool(true)
                || values.iter().next().is_some(),
            "contract: {label}: required header {name} is missing"
        );
        let schema = resolve(format!("{header}/schema"));
        // Header values are text; a numeric schema describes the parsed value.
        let numeric = matches!(
            DOCUMENT.pointer(&schema).unwrap()["type"].as_str(),
            Some("integer" | "number")
        );
        for value in values {
            let text = value
                .to_str()
                .unwrap_or_else(|_| panic!("contract: {label}: header {name} is not text"));
            let instance = numeric
                .then(|| serde_json::from_str(text).ok())
                .flatten()
                .unwrap_or_else(|| Value::from(text));
            check_value(&format!("{label}: header {name}"), &schema, &instance);
        }
    }
    let content = declared["content"].as_object();
    let Some(media_type) = media_type else {
        assert!(
            content.is_none_or(|content| content.is_empty()) || method == Method::HEAD,
            "contract: {label}: response has no body but the contract declares one"
        );
        return None;
    };
    assert!(
        content.is_some_and(|content| content.contains_key(&media_type)),
        "contract: {label}: media type {media_type} is not documented"
    );
    // Event streams are checked frame by frame, through `check_event`.
    if media_type != "application/json" || method == Method::HEAD {
        return None;
    }
    let schema = format!("{pointer}/content/{}/schema", escape(&media_type));
    Some((label, schema))
}

/// Picks the template whose literal segments match the most of `path`, so
/// `/config/sources` beats `/config/{id}`.
fn template_for(path: &str) -> Option<&'static str> {
    let segments: Vec<_> = path.split('/').collect();
    DOCUMENT["paths"]
        .as_object()
        .unwrap()
        .keys()
        .filter_map(|template| {
            let parts: Vec<_> = template.split('/').collect();
            (parts.len() == segments.len()).then_some(())?;
            let mut literal = 0;
            for (part, segment) in parts.iter().zip(&segments) {
                if part.starts_with('{') && part.ends_with('}') {
                    (!segment.is_empty()).then_some(())?;
                } else if part == segment {
                    literal += 1;
                } else {
                    return None;
                }
            }
            Some((literal, template.as_str()))
        })
        .max_by_key(|(literal, _)| *literal)
        .map(|(_, template)| template)
}

/// Follows `$ref` chains from the object at `pointer` to the pointer of its target.
fn resolve(mut pointer: String) -> String {
    while let Some(target) = DOCUMENT.pointer(&pointer).unwrap()["$ref"].as_str() {
        pointer = target.strip_prefix('#').unwrap().to_owned();
    }
    pointer
}

fn escape(segment: &str) -> String {
    segment.replace('~', "~0").replace('/', "~1")
}

fn check_json(label: &str, pointer: &str, bytes: &[u8]) {
    let body: Value = serde_json::from_slice(bytes)
        .unwrap_or_else(|error| panic!("contract: {label}: body is not JSON: {error}"));
    check_value(label, pointer, &body);
}

fn check_value(label: &str, pointer: &str, instance: &Value) {
    let validator = VALIDATORS
        .lock()
        .unwrap()
        .entry(pointer.to_owned())
        .or_insert_with(|| {
            // JSON pointers in a URI fragment are percent-encoded.
            let fragment = pointer.replace('{', "%7B").replace('}', "%7D");
            let schema = serde_json::json!({ "$ref": format!("{CONTRACT_URL}#{fragment}") });
            let validator = jsonschema::options()
                .with_draft(Draft::Draft202012)
                // 2020-12 treats `format` as an annotation unless asked.
                .should_validate_formats(true)
                .with_registry(&REGISTRY)
                .build(&schema)
                .unwrap_or_else(|error| panic!("contract: {label}: {error}"));
            Arc::new(validator)
        })
        .clone();
    let errors: Vec<_> = validator
        .iter_errors(instance)
        .filter(|error| {
            let path = error.instance_path().to_string();
            !KNOWN_VALUE_DRIFT
                .iter()
                .any(|&(known, at, _)| known == label && at == path)
        })
        .map(|error| format!("{} at {}", error, error.instance_path()))
        .collect();
    assert!(
        errors.is_empty(),
        "contract: {label}: {}\nvalue: {instance}",
        errors.join("; ")
    );
}

#[test]
fn revision_sources_and_detail_files_share_a_named_schema() {
    use serde_json::json;
    let schemas = &DOCUMENT["components"]["schemas"];
    let source = &schemas["HonkRevisionSource"];
    assert_eq!(source["type"], "object");
    assert_eq!(source["required"], json!(["path", "sha256"]));
    let reference = "#/components/schemas/HonkRevisionSource";
    assert_eq!(
        schemas["HonkRevision"]["properties"]["sources"]["items"]["$ref"],
        reference
    );
    let files = &schemas["HonkRevisionDetail"]["allOf"][1]["properties"]["files"];
    assert_eq!(files["items"]["allOf"][0]["$ref"], reference);

    let pointer = "/components/schemas/HonkRevisionDetail";
    let hash = "a".repeat(64);
    let detail = json!({
        "revision": 1, "parent": null, "restored_from": null, "name": null,
        "created_at": "2026-01-01T00:00:00Z", "principal": "control", "origin": "import",
        "content_sha256": hash, "bytes": 4,
        "sources": [{"path": "main.dae", "sha256": hash}],
        "files": [{"path": "main.dae", "sha256": hash, "parent": null, "content": "# ok"}]
    });
    check_value("revision detail", pointer, &detail);
    let validator = VALIDATORS.lock().unwrap()[pointer].clone();
    for key in ["sources", "files"] {
        for field in ["path", "sha256"] {
            let mut missing = detail.clone();
            missing[key][0].as_object_mut().unwrap().remove(field);
            assert!(!validator.is_valid(&missing), "{key} without {field}");
        }
        let mut malformed = detail.clone();
        malformed[key][0]["sha256"] = json!("bad");
        assert!(!validator.is_valid(&malformed));
    }
}

#[test]
fn node_detail_health_items_extend_health_observation_with_history() {
    use serde_json::json;
    // The outer Node also constrains health. Validate the item directly, as code generators see it.
    let pointer = "/components/schemas/NodeDetail/allOf/1/properties/health/items";
    let parts = &DOCUMENT.pointer(pointer).unwrap()["allOf"];
    assert_eq!(parts[0]["$ref"], "#/components/schemas/HealthObservation");
    assert_eq!(parts[1]["required"], json!(["history"]));
    let at = "2026-01-01T00:00:00Z";
    let health = json!({
        "transport": "tcp", "purpose": "data", "ip_version": "ipv4", "warmth": "warm",
        "measurement": "tcp_connect", "sample_source": "probe", "state": "healthy",
        "latency_ms": 12, "moving_avg_ms": 12, "avg10_ms": 12, "observed_at": at, "error": null,
        "history": [{"observed_at": at, "latency_ms": 12}]
    });
    check_value("node detail health", pointer, &health);
    check_value(
        "node detail",
        "/components/schemas/NodeDetail",
        &json!({
            "id": "n1", "name": "node", "protocol": "socks5", "server": "node.invalid", "port": 443,
            "tls": false, "hops": null, "subscription_tag": null, "group_ids": [], "health": [health]
        }),
    );
    let validator = VALIDATORS.lock().unwrap()[pointer].clone();
    for field in health.as_object().unwrap().keys() {
        let mut missing = health.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert!(!validator.is_valid(&missing), "health without {field}");
    }
    let mut incomplete = health;
    incomplete["history"][0]
        .as_object_mut()
        .unwrap()
        .remove("latency_ms");
    assert!(!validator.is_valid(&incomplete));
}

#[test]
fn bare_tcp_admission_is_a_closed_pair_of_uint64_strings() {
    use serde_json::json;
    let pointer = "/components/schemas/Datapath/properties/x-honk/properties/tcp_admission";
    let pre = "pre_accept_capacity_drops";
    let post = "post_accept_budget_aborts";
    let pair = json!({pre: "9007199254740993", post: u64::MAX.to_string()});
    check_value("TCP admission", pointer, &pair);
    let validators = VALIDATORS.lock().unwrap();
    let schema = &validators[pointer];
    for key in [pre, post] {
        let mut value = pair.clone();
        value.as_object_mut().unwrap().remove(key);
        assert!(!schema.is_valid(&value));
        for bad in [
            json!(0),
            json!(null),
            json!("01"),
            json!("18446744073709551616"),
        ] {
            value[key] = bad;
            assert!(!schema.is_valid(&value));
        }
    }
    for extra in ["ip", "uid"] {
        let mut value = pair.clone();
        value[extra] = json!("0");
        assert!(!schema.is_valid(&value));
    }
}

#[test]
fn provider_error_http_status_is_an_optional_integer() {
    use serde_json::json;
    let pointer = "/components/schemas/Provider/properties/last_error";
    let mut error =
        json!({"code":"fetch_failed", "message":"Failed", "details":{"stage":"parse_failed"}});
    check_value("provider parse failure", pointer, &error);
    error["details"] = json!({"stage":"http_status_rejected", "http_status":403});
    check_value("provider HTTP failure", pointer, &error);
    let schema = VALIDATORS.lock().unwrap()[pointer].clone();
    for bad in [json!("403"), json!(null), json!(99), json!(1000)] {
        error["details"]["http_status"] = bad;
        assert!(!schema.is_valid(&error));
    }
}

#[test]
fn provider_route_requests_match_the_create_and_patch_schemas() {
    let create = "/paths/~1api~1v1~1providers/post/requestBody/content/application~1json/schema";
    let patch = "/paths/~1api~1v1~1x-honk~1providers~1{provider_id}/patch/requestBody/content/application~1json/schema";
    for route in ["direct", "routing", "East exit"] {
        check_value(
            "create provider",
            create,
            &serde_json::json!({"name":"feed","kind":"subscription","url":"https://example.test/sub","route":route}),
        );
        check_value("patch provider", patch, &serde_json::json!({"route":route}));
    }
    check_value(
        "clear provider route",
        patch,
        &serde_json::json!({"route":null}),
    );
}

#[tokio::test]
async fn preview_reports_the_terminal_code_for_each_skipped_line() {
    let app =
        super::TestApp::new(|config| config.experimental.native_api.config_write = false).await;
    let before = app.control.published().load().config.clone();
    let cases = [
        ("invalid-private-link", "config-parse", None),
        (
            "unknown://example.test",
            "unknown-protocol",
            Some("config.protocol"),
        ),
        (
            "vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.test:443?mux=off&padding=false",
            "invalid-config-value",
            Some("nodes.multiplex.padding"),
        ),
        (
            "vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.test:443?vless_mode=",
            "removed-vless-mode",
            Some("nodes.vless_mode"),
        ),
        (
            "vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.test:443?packet-encoding=xudp",
            "unsupported-vless-parameter",
            Some("nodes.packet_encoding"),
        ),
        (
            "vless://b831381d-6324-4d53-ad4f-8cda48b30811@example.test:443?packetEncoding=xudp&packetEncoding=xudp",
            "duplicate-vless-parameter",
            Some("nodes.packet_encoding"),
        ),
        (
            "wg://example.test:443?peers=two",
            "unsupported-wireguard-peers",
            Some("nodes.peers"),
        ),
        (
            "trojan://private-password@hidden.example:443?security=none#private-name",
            "invalid-config-value",
            Some("nodes.tls"),
        ),
        (
            "wg://private-key@hidden.example:443#private-name",
            "invalid-config-value",
            Some("nodes.wg_private_key"),
        ),
    ];
    let text = cases.map(|(line, ..)| line).join("\n");
    let response = app
        .client
        .post(app.url("/api/v1/x-honk/nodes/preview"))
        .bearer_auth(super::SECRET)
        .json(&serde_json::json!({"text":text}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let value: Value = response.json().await.unwrap();
    let expected: Vec<_> = cases
        .iter()
        .enumerate()
        .map(|(i, (_, code, field))| {
            let mut row = serde_json::json!({"line": i + 1, "code": code});
            if let Some(field) = field {
                row["field"] = Value::from(*field);
            }
            row
        })
        .collect();
    assert_eq!(value["skipped"], Value::Array(expected));
    assert!(Arc::ptr_eq(&before, &app.control.published().load().config));
    let wire = value.to_string();
    for private in [
        "private-",
        "hidden.example",
        "example.test",
        "b831381d",
        "://",
        "@",
    ] {
        assert!(!wire.contains(private));
    }
    app.shutdown().await;
}

struct ConfigDaemon {
    daemon: tokio::process::Child,
    dir: tempfile::TempDir,
    original: String,
    config: String,
    addr: std::net::SocketAddr,
    client: ContractClient,
    snapshot: Value,
}

async fn config_daemon() -> ConfigDaemon {
    use std::time::Duration;

    let dir = tempfile::tempdir().unwrap();
    let port = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = port.local_addr().unwrap();
    let main = dir.path().join("main.dae");
    let original = format!(
        "global {{\n data_dir: '{}'\n tproxy_port: 0\n nfqueue_enable: false\n store_subscribe: false\n tcp_check_url: 'http://127.0.0.1:9/first', 'http://127.0.0.1:9/unused'\n}}\ninclude {{ 'auth.dae' }}\nrouting {{ fallback: direct }}\n",
        dir.path().display()
    );
    std::fs::write(&main, &original).unwrap();
    std::fs::write(dir.path().join("auth.dae"), format!("experimental {{ native_api {{\n enabled: true\n listen: '{addr}'\n secret: '{}'\n config_write: true\n}} }}\n", super::SECRET)).unwrap();
    let client = ContractClient(
        Client::builder()
            .no_proxy()
            .timeout(super::IO_TIMEOUT)
            .build()
            .unwrap(),
    );
    let config = format!("http://{addr}/api/v1/config");
    drop(port);
    let mut daemon = tokio::process::Command::new(env!("CARGO_BIN_EXE_honk-core"))
        .arg("--mock-ebpf")
        .arg("--config")
        .arg(&main)
        .env("TOKIO_WORKER_THREADS", "2")
        .env("RUST_LOG", "warn")
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let snapshot = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            assert!(
                daemon.try_wait().unwrap().is_none(),
                "mock daemon exited before serving its sources"
            );
            if let Ok(res) = client.get(&config).bearer_auth(super::SECRET).send().await
                && res.status().is_success()
            {
                break res.json::<Value>().await.unwrap();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    ConfigDaemon {
        daemon,
        dir,
        original,
        config,
        addr,
        client,
        snapshot,
    }
}

#[tokio::test]
async fn full_validate_diff_matches_the_http_contract() {
    let ConfigDaemon {
        mut daemon,
        original,
        config,
        client,
        snapshot,
        dir: _dir,
        ..
    } = config_daemon().await;
    let validate = |body: &Value| {
        client
            .post(format!("{config}/validate"))
            .bearer_auth(super::SECRET)
            .json(body)
    };
    let mut candidate = serde_json::json!({"mode":"full","sources":[{"id":snapshot["sources"][0]["id"],"content":original.replace("fallback: direct","fallback: block")}]});
    let plain: Value = validate(&candidate)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(plain["valid"], true);
    assert_eq!(
        plain["x-honk"]["compatibility"],
        snapshot["x-honk"]["compatibility"]
    );
    let report = &plain["x-honk"]["compatibility"];
    assert_eq!(report["total_count"], 1);
    assert_eq!(report["max_items"], 128);
    assert_eq!(report["items"][0]["code"], "first-http-target");
    assert!(!report.to_string().contains("/unused"));
    assert!(plain.get("diff").is_none());
    candidate["include_diff"] = true.into();
    check_value(
        "validate semantic diff",
        "/components/schemas/ConfigValidationRequest",
        &candidate,
    );
    let compared: Value = validate(&candidate)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(compared["diff"]["base_revision"], snapshot["revision"]);
    assert_eq!(
        compared["diff"]["base_generation_id"],
        snapshot["generation_id"]
    );
    assert_eq!(compared["diff"]["routing"]["fallback_changed"], true);
    candidate["mode"] = "syntax".into();
    let rejected = validate(&candidate).send().await.unwrap();
    assert_eq!(rejected.status(), 422);
    assert_eq!(
        rejected.json::<Value>().await.unwrap()["error"]["code"],
        "unsupported_value"
    );
    daemon.kill().await.unwrap();
}

#[tokio::test]
async fn include_in_request_and_entry_precondition_match_the_http_contract() {
    use std::time::Duration;
    let ConfigDaemon {
        mut daemon,
        dir,
        addr,
        config,
        client,
        snapshot,
        ..
    } = config_daemon().await;
    let entry = &snapshot["sources"][0];
    let body = serde_json::json!({"path":"extra.dae","content":"# extra\n","include_in":{"source_id":entry["id"]}});
    check_value(
        "create included source",
        "/paths/~1api~1v1~1config~1sources/post/requestBody/content/application~1json/schema",
        &body,
    );
    let create = || {
        client
            .post(format!("{config}/sources"))
            .bearer_auth(super::SECRET)
            .json(&body)
    };
    let missing = create().send().await.unwrap();
    assert_eq!(missing.status(), 428);
    let stale = create()
        .header("if-match", "\"stale\"")
        .send()
        .await
        .unwrap();
    assert_eq!(stale.status(), 412);
    assert!(!dir.path().join("extra.dae").exists());
    let tag = format!("\"{}\"", entry["content_sha256"].as_str().unwrap());
    let response = create().header("if-match", tag).send().await.unwrap();
    assert_eq!(response.status(), 202);
    let operation: Value = response.json().await.unwrap();
    let href = format!("http://{addr}{}", operation["href"].as_str().unwrap());
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let operation: Value = client
                .get(&href)
                .bearer_auth(super::SECRET)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            match operation["status"].as_str() {
                Some("succeeded") => break,
                Some("queued" | "running") => tokio::time::sleep(Duration::from_millis(10)).await,
                _ => panic!("creation did not activate: {operation}"),
            }
        }
    })
    .await
    .unwrap();
    let after: Value = client
        .get(&config)
        .bearer_auth(super::SECRET)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let child = after["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["path"] == "extra.dae")
        .unwrap();
    assert_eq!(child["parent_source_id"], entry["id"]);
    assert_eq!(
        std::fs::read_to_string(dir.path().join("extra.dae")).unwrap(),
        "# extra\n"
    );
    daemon.kill().await.unwrap();
}

#[tokio::test]
async fn exit_ip_admission_discovery_and_block_match_the_wire_contract() {
    use serde_json::json;
    let ConfigDaemon {
        mut daemon,
        addr,
        client,
        dir: _dir,
        ..
    } = config_daemon().await;
    let base = format!("http://{addr}");
    let path = "/api/v1/x-honk/exit-ip";
    let request = || {
        client
            .post(format!("{base}{path}"))
            .bearer_auth(super::SECRET)
    };
    let discovery = client
        .get(format!("{base}/api"))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert!(discovery.pointer("/links/x-honk/exit_ip").is_none());
    let discovery = client
        .get(format!("{base}/api"))
        .bearer_auth(super::SECRET)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(discovery["links"]["x-honk"]["exit_ip"], path);
    // Source readback is available before the daemon publishes its running phase.
    let capabilities = tokio::time::timeout(std::time::Duration::from_secs(15), async {
        loop {
            let value: Value = client
                .get(format!("{base}/api/v1/capabilities"))
                .bearer_auth(super::SECRET)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            if value["resources"]["x-honk"]["exit_ip"]["available"] == true {
                break value;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("mock daemon never admitted exit-IP diagnostics");
    assert_eq!(
        capabilities["resources"]["x-honk"]["exit_ip"]["limits"]["max_active"],
        4
    );
    for resource in ["config", "config_validate"] {
        let extension = &capabilities["resources"][resource]["x-honk"];
        assert_eq!(extension["compatibility"], true);
        assert_eq!(extension["max_compatibility_items"], 128);
    }
    let target = json!({"type":"node","node_id":honk_config::config::BLOCK_NODE_ID});
    assert_eq!(request().body("{}").send().await.unwrap().status(), 415);
    for input in [
        json!({"target":target,"url":"http://invalid"}),
        json!({"target":{"type":"node","node_id":"id","host":"invalid"}}),
    ] {
        assert_eq!(request().json(&input).send().await.unwrap().status(), 400);
    }
    assert_eq!(
        client
            .post(format!("{base}{path}?x=1"))
            .bearer_auth(super::SECRET)
            .json(&json!({"target":target}))
            .send()
            .await
            .unwrap()
            .status(),
        400
    );
    for unknown in [
        json!({"type":"node","node_id":"missing"}),
        json!({"type":"group","group_id":"missing"}),
    ] {
        assert_eq!(
            request()
                .json(&json!({"target":unknown}))
                .send()
                .await
                .unwrap()
                .status(),
            404
        );
    }
    let reply = request()
        .json(&json!({"target":target,"ip_version":"ipv4"}))
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status(), 200);
    let row = reply.json::<Value>().await.unwrap();
    assert_eq!(row["ipv4"]["error"], "target_blocked");
    assert!(row["ipv6"].is_null());
    daemon.kill().await.unwrap();
}

#[test]
fn connection_mac_filter_and_optional_full_detail_are_in_the_contract() {
    let path = &DOCUMENT["paths"]["/api/v1/connections"];
    for method in ["get", "delete"] {
        assert!(
            path[method]["parameters"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["$ref"] == "#/components/parameters/Mac")
        );
    }
    let connection = &DOCUMENT["components"]["schemas"]["Connection"];
    assert!(
        !connection["required"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p == "src_mac")
    );
    assert_eq!(
        connection["properties"]["src_mac"]["type"],
        serde_json::json!(["string", "null"])
    );
}

/// Reads the suite's scenario tests never reach still have to match the contract.
#[tokio::test]
async fn every_parameterless_read_matches_the_contract() {
    let app = super::TestApp::new(|_| {}).await;
    for (template, item) in DOCUMENT["paths"].as_object().unwrap() {
        if item.get("get").is_some() && !template.contains('{') {
            app.get(template).send().await.unwrap();
        }
    }
    app.shutdown().await;
}

#[tokio::test]
async fn writable_affinity_patch_matches_openapi() {
    use serde_json::json;
    use std::{fs, net::TcpListener, time::Duration};
    use tokio::time::{sleep, timeout};

    let dir = tempfile::tempdir().unwrap();
    let main = dir.path().join("main.dae");
    let editable = dir.path().join("groups.dae");
    let api = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = api.local_addr().unwrap();
    let proxy = TcpListener::bind("[::]:0").unwrap();
    fs::write(&main, format!("include {{ 'groups.dae' }}\nglobal {{\n data_dir: '{}'\n tproxy_port: {}\n nfqueue_enable: false\n store_subscribe: false\n preconnect_node_count: 0\n tcp_check_url: 'http://127.0.0.1:1/'\n udp_check_dns: '127.0.0.1:53'\n}}\nexperimental {{ native_api {{\n enabled: true\n listen: '{addr}'\n secret: '{}'\n config_write: true\n}} }}\nrouting {{ fallback: direct }}\n", dir.path().join("state").display(), proxy.local_addr().unwrap().port(), super::SECRET)).unwrap();
    fs::write(
        &editable,
        "group { G {\n policy: score\n final: direct\n} }\n",
    )
    .unwrap();
    let client = ContractClient(
        Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(super::IO_TIMEOUT)
            .build()
            .unwrap(),
    );
    let get = |path: &str| {
        client
            .get(format!("http://{addr}{path}"))
            .bearer_auth(super::SECRET)
    };
    drop((api, proxy));
    let mut daemon = tokio::process::Command::new(env!("CARGO_BIN_EXE_honk-core"))
        .arg("--config")
        .arg(&main)
        .arg("--mock-ebpf")
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    timeout(Duration::from_secs(20), async {
        // The catalog is readable before the configuration coordinator starts.
        loop {
            assert_eq!(daemon.try_wait().unwrap(), None, "mock daemon exited");
            match get("/api/v1/capabilities").send().await {
                Ok(response) => {
                    let resources = &super::response_json(response).await["resources"];
                    let writable = resources["config"]["writable"].as_bool().unwrap();
                    let patch = resources["groups"]["config_patch"].as_bool().unwrap();
                    if writable && patch {
                        break;
                    }
                }
                Err(error) => {
                    let error = anyhow::Error::new(error);
                    let cause = error.root_cause().downcast_ref::<std::io::Error>();
                    assert_eq!(
                        cause.map(std::io::Error::kind),
                        Some(std::io::ErrorKind::ConnectionRefused),
                        "{error:#}"
                    );
                }
            }
            sleep(Duration::from_millis(25)).await;
        }
        let groups = super::response_json(get("/api/v1/groups").send().await.unwrap()).await;
        let detail = format!("/api/v1/groups/{}", groups[0]["id"].as_str().unwrap());
        let config = format!("{detail}/config");
        for path in [&detail, &config] {
            let response = get(path).send().await.unwrap();
            assert_eq!(response.status(), 200);
            let doc: Value = response.json().await.unwrap();
            assert_eq!(doc["config"].get("tcp_udp_affinity"), Some(&Value::Null));
        }
        let etag = get(&config).send().await.unwrap().headers()["etag"].clone();
        let path = "/config/tcp_udp_affinity";
        let other = "/config/interrupt_connections";
        let body = json!([
            {"op":"test","path":path,"value":null}, {"op":"add","path":path,"value":true},
            {"op":"copy","from":path,"path":other}, {"op":"remove","path":path},
            {"op":"move","from":other,"path":path}, {"op":"test","path":path,"value":true},
            {"op":"replace","path":path,"value":null}, {"op":"replace","path":path,"value":false}
        ]);
        check_value("affinity patch", "/components/schemas/JsonPatch", &body);
        let response = client
            .patch(format!("http://{addr}{config}"))
            .bearer_auth(super::SECRET)
            .header("if-match", etag)
            .header(CONTENT_TYPE, "application/json-patch+json")
            .body(body.to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 202);
        let location = response.headers()["location"].clone();
        let accepted: Value = response.json().await.unwrap();
        let href = accepted["href"].as_str().unwrap();
        assert_eq!(location, href);
        loop {
            let op: Value = get(href).send().await.unwrap().json().await.unwrap();
            match op["status"].as_str().unwrap() {
                "queued" | "running" => sleep(Duration::from_millis(25)).await,
                "succeeded" => break,
                _ => panic!("{op}"),
            }
        }
        let after: Value = get(&config).send().await.unwrap().json().await.unwrap();
        assert_eq!(after["config"]["tcp_udp_affinity"], false);
        assert!(
            fs::read_to_string(editable)
                .unwrap()
                .contains("tcp_udp_affinity: 'false'")
        );
    })
    .await
    .unwrap();
    daemon.kill().await.unwrap();
}

#[test]
fn probe_batch_deadline_and_expansion_error_contract() {
    use serde_json::json;
    let request = "/paths/~1api~1v1~1probes/post/requestBody/content/application~1json/schema";
    let result = "/components/schemas/ProbeTargetResponse";
    let exit = "/components/schemas/SingleProbeTarget";
    let overflow = "/paths/~1api~1v1~1probes/post/responses/413/content/application~1json/schema";
    let a = "0b17b6a2-1192-46ed-a238-805c60fe0001";
    let b = "0b17b6a2-1192-46ed-a238-805c60fe0002";
    let target = json!({"type":"nodes","node_ids":[a,b]});
    let input = json!({"target":target,"kind":"http","transport":["tcp"],"ip_version":"ipv4","warmth":"cold"});
    let validator = |path: &str, example: &Value| {
        check_value("batch probes", path, example);
        VALIDATORS.lock().unwrap()[path].clone()
    };
    let request = validator(request, &input);
    let result = validator(result, &target);
    let exit = validator(exit, &json!({"type":"node","node_id":a}));
    assert!(!exit.is_valid(&target));
    assert_eq!(
        DOCUMENT["components"]["schemas"]["ProbeRequest"]["properties"]["attempt_timeout_ms"]["default"],
        5000
    );
    for ms in [499, 500, 5000, 15000, 15001] {
        let mut row = input.clone();
        row["attempt_timeout_ms"] = json!(ms);
        assert_eq!(request.is_valid(&row), (500..=15000).contains(&ms));
    }
    for ids in [
        json!([]),
        json!([a, a]),
        json!(["not-a-uuid"]),
        json!([null]),
    ] {
        let mut row = input.clone();
        row["target"]["node_ids"] = ids;
        assert!(!request.is_valid(&row));
        assert!(!result.is_valid(&row["target"]));
    }
    let mut mixed = input.clone();
    mixed["members"] = json!("direct");
    assert!(!request.is_valid(&mixed));
    let mut extra = input.clone();
    extra["target"]["node_id"] = json!(a);
    assert!(!request.is_valid(&extra));
    let ids: Vec<_> = (0..257).map(|_| uuid::Uuid::new_v4()).collect();
    for (family, transports, max) in [
        ("ipv4", json!(["tcp"]), 256),
        ("any", json!(["tcp"]), 128),
        ("ipv4", json!(["tcp", "udp"]), 128),
        ("any", json!(["tcp", "udp"]), 64),
    ] {
        let mut row = input.clone();
        row["kind"] = json!("dns");
        row["transport"] = transports;
        row["ip_version"] = json!(family);
        for n in [max, max + 1] {
            row["target"]["node_ids"] = json!(&ids[..n]);
            assert_eq!(request.is_valid(&row), n == max);
        }
    }
    let mut error = json!({"request_id":"r","error":{"code":"request_too_large","message":"limit","details":{"group_id":a,"group_name":"child","max_results":256}}});
    let expansion = validator(overflow, &error);
    for field in ["group_id", "group_name", "max_results"] {
        let mut bad = error.clone();
        bad["error"]["details"]
            .as_object_mut()
            .unwrap()
            .remove(field);
        assert!(!expansion.is_valid(&bad));
    }
    error["error"]["details"]["max_results"] = json!(257);
    assert!(!expansion.is_valid(&error));
    error["error"]["details"] = Value::Null;
    assert!(expansion.is_valid(&error));
}
