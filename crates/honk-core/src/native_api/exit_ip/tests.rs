use super::*;
use axum::body::{Body, to_bytes};
use honk_config::{
    Config,
    group::{Group, GroupPolicy},
    node::Node,
};
use honk_outbound::{
    alive::ProbeDomain,
    group::SelectionNetwork,
    proxy::{ProtocolEntry, ProxyRegistry, ProxyStream, TcpOutbound},
};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};
use tokio_rustls::{TlsAcceptor, rustls};

#[cfg(all(feature = "embedded", packet_datapath))]
pub(crate) async fn hold_drain(service: &ExitIpService) -> tokio::sync::MutexGuard<'_, ()> {
    service.drain.lock().await
}

pub(crate) fn tls(state: &NativeState, peers: [SocketAddr; 2], timeout: Duration) -> TlsAcceptor {
    tls_with_names(
        state,
        peers,
        timeout,
        vec!["1.1.1.1".into(), "2606:4700:4700::1111".into()],
    )
}
fn tls_with_names(
    state: &NativeState,
    peers: [SocketAddr; 2],
    timeout: Duration,
    names: Vec<String>,
) -> TlsAcceptor {
    let cert = rcgen::generate_simple_self_signed(names).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let der = cert.cert.der().clone();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der.clone()).unwrap();
    let client = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der], key.into())
        .unwrap();
    let s = &state.observation.exit_ip;
    assert!(s.client.set(marked_http::Client::with_tls(client)).is_ok());
    s.fixture.set((peers, timeout)).unwrap();
    TlsAcceptor::from(Arc::new(server))
}
async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}
async fn headers(s: &mut (impl AsyncReadExt + Unpin)) {
    let mut b = Vec::new();
    while !b.ends_with(b"\r\n\r\n") {
        b.push(s.read_u8().await.unwrap());
        assert!(b.len() < 4096);
    }
    assert!(b.starts_with(b"GET /cdn-cgi/trace HTTP/1.1\r\n"));
}
pub(crate) async fn answer(
    l: &TcpListener,
    tls: TlsAcceptor,
    status: u16,
    body: impl AsRef<[u8]>,
    location: Option<SocketAddr>,
) {
    let mut bytes = format!(
        "HTTP/1.1 {status} Reply\r\nContent-Length: {}\r\n",
        body.as_ref().len()
    )
    .into_bytes();
    if let Some(addr) = location {
        bytes.extend(format!("Location: https://{addr}/secret\r\n").bytes());
    }
    bytes.extend_from_slice(b"\r\n");
    bytes.extend_from_slice(body.as_ref());
    let (s, _) = tokio::time::timeout(Duration::from_secs(3), l.accept())
        .await
        .expect("expected local trace dial")
        .unwrap();
    let mut s = tls.accept(s).await.unwrap();
    headers(&mut s).await;
    s.write_all(&bytes).await.unwrap();
    s.flush().await.unwrap();
}
fn query(target: Value, mode: &str) -> Request {
    Request::builder()
        .method("POST")
        .uri(PATH)
        .header("content-type", "application/json")
        .body(Body::from(
            json!({"target":target,"ip_version":mode}).to_string(),
        ))
        .unwrap()
}
fn node_target(id: Uuid) -> Value {
    json!({"type":"node","node_id":id})
}
fn direct() -> Value {
    node_target(honk_config::config::DIRECT_NODE_ID)
}
async fn response(state: Arc<NativeState>, target: Value, mode: &str) -> (StatusCode, Value) {
    let resp = serve(state, query(target, mode), &RequestId("test".into()))
        .await
        .unwrap_or_else(IntoResponse::into_response);
    let status = resp.status();
    let body = to_bytes(resp.into_body(), 16384).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}
#[tokio::test]
async fn missing_handler_is_not_direct_and_wrong_ip_san_is_rejected() {
    let node = Node::from_share_link("socks5://127.0.0.1:1#missing").unwrap();
    let mut cfg = Config::default();
    cfg.nodes.push(node.clone());
    let mut state = super::super::tests::configured_state(cfg).await;
    Arc::get_mut(&mut state).unwrap().proxy_registry = Arc::new(ProxyRegistry::new());
    let l = listener().await;
    let addr = l.local_addr().unwrap();
    let acceptor = tls_with_names(&state, [addr; 2], TIMEOUT, vec!["localhost".into()]);
    let (_, missing) = response(state.clone(), node_target(node.id), "ipv4").await;
    assert_eq!(missing["ipv4"]["error"], "protocol_unsupported");
    assert!(missing["ipv4"]["socket_error"].is_null());
    assert!(
        tokio::time::timeout(Duration::from_millis(20), l.accept())
            .await
            .is_err()
    );
    let (_, (_, bad_cert)) = tokio::join!(
        async {
            let (s, _) = l.accept().await.unwrap();
            assert!(acceptor.accept(s).await.is_err());
        },
        response(state.clone(), direct(), "ipv4")
    );
    assert_eq!(bad_cert["ipv4"]["error"], "tls_failed");
    state.shutdown.request();
    assert_eq!(response(state, direct(), "ipv4").await.0, 503);
}

#[tokio::test]
async fn trace_bounds_and_no_redirect_over_verified_tls() {
    let l = listener().await;
    let forbidden = listener().await;
    let addr = l.local_addr().unwrap();
    let state = super::super::tests::state().await;
    let tls = tls(&state, [addr; 2], TIMEOUT);
    for (status, body, err) in [
        (
            200,
            format!(
                "ip=192.0.2.7\npad={}",
                "a".repeat(4096 - "ip=192.0.2.7\npad=".len())
            ),
            Value::Null,
        ),
        (
            200,
            format!(
                "ip=192.0.2.7\npad={}",
                "a".repeat(4097 - "ip=192.0.2.7\npad=".len())
            ),
            json!("response_too_large"),
        ),
        (200, "country=XX".into(), json!("invalid_trace")),
        (
            200,
            "ip=192.0.2.7\nip=192.0.2.7".into(),
            json!("invalid_trace"),
        ),
        (200, "ip=2001:db8::7".into(), json!("invalid_trace")),
        (
            302,
            "private-response-sentinel".into(),
            json!("redirect_rejected"),
        ),
        (
            403,
            "private-response-sentinel".into(),
            json!("http_status_rejected"),
        ),
    ] {
        let (_, (code, result)) = tokio::join!(
            answer(
                &l,
                tls.clone(),
                status,
                body,
                Some(forbidden.local_addr().unwrap())
            ),
            response(state.clone(), direct(), "ipv4")
        );
        assert_eq!(code, 200);
        assert_eq!(result["ipv4"]["error"], err, "{result}");
        if err.is_null() {
            assert_eq!(result["ipv4"]["ip"], "192.0.2.7");
        }
        assert!(result["ipv4"]["socket_error"].is_null() && result["ipv6"].is_null());
        assert!(!result.to_string().contains("private-response-sentinel"));
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(25), forbidden.accept())
            .await
            .is_err()
    );
}
#[tokio::test]
async fn family_strategy_observes_only_requested_peers() {
    let a = listener().await;
    let b = TcpListener::bind("[::1]:0").await.unwrap();
    let state = super::super::tests::state().await;
    let tls = tls(
        &state,
        [a.local_addr().unwrap(), b.local_addr().unwrap()],
        TIMEOUT,
    );
    let (_, (_, auto)) = tokio::join!(
        answer(&a, tls.clone(), 200, "ip=192.0.2.9", None),
        response(state.clone(), direct(), "auto")
    );
    assert!(auto["ipv6"].is_null());
    assert_eq!(auto["ipv4"]["ip"], "192.0.2.9");
    assert!(
        tokio::time::timeout(Duration::from_millis(25), b.accept())
            .await
            .is_err()
    );
    let (_, _, (_, auto)) = tokio::join!(
        answer(&a, tls.clone(), 500, "", None),
        answer(&b, tls.clone(), 200, "ip=2001:db8::7", None),
        response(state.clone(), direct(), "auto")
    );
    assert_eq!(auto["ipv6"]["ip"], "2001:db8::7");
    let (_, _, (code, both)) = tokio::join!(
        answer(&a, tls.clone(), 200, "ip=192.0.2.9", None),
        answer(&b, tls, 500, "", None),
        response(state, direct(), "both")
    );
    assert_eq!(code, 200);
    assert_eq!(both["ipv4"]["ip"], "192.0.2.9");
    assert_eq!(both["ipv6"]["error"], "http_status_rejected");
}
#[tokio::test]
async fn group_exit_uses_both_physical_hops_and_reports_terminal_node() {
    let front = crate::test_support::socks5_relay().await;
    let exit = crate::test_support::socks5_relay().await;
    let [chain, entry, land] = crate::test_support::socks5_chain(&front, &exit);
    let mut cfg = Config::default();
    cfg.nodes
        .extend([entry.clone(), land.clone(), chain.clone()]);
    cfg.groups.push(Group {
        name: "exit-group".into(),
        nodes: vec![entry.id],
        exit: Some(land.name.clone()),
        policy: GroupPolicy::Selector,
        ..Default::default()
    });
    let state = super::super::tests::configured_state(cfg).await;
    let l = listener().await;
    let addr = l.local_addr().unwrap();
    let tls = tls(&state, [addr; 2], TIMEOUT);
    let group = state.observation.core.catalog.snapshot().groups["exit-group"].clone();
    for target in [
        json!({"type":"group","group_id":group}),
        node_target(chain.id),
    ] {
        let (_, (_, reply)) = tokio::join!(
            answer(&l, tls.clone(), 200, "ip=198.51.100.99", None),
            response(state.clone(), target, "ipv4")
        );
        assert_eq!(reply["ipv4"]["resolved_node_id"], land.id.to_string());
        assert_eq!(reply["ipv4"]["ip"], "198.51.100.99");
        assert_eq!(front.requests.lock().pop(), Some(exit.addr));
        assert_eq!(exit.requests.lock().pop(), Some(addr));
        assert!(state.alive_set.health_observations(entry.id).is_empty());
    }
}
#[tokio::test]
async fn both_attributes_each_selected_leaf_without_advancing_group_state() {
    let one = crate::test_support::socks5_relay().await;
    let two = crate::test_support::socks5_relay().await;
    let [_, a, b] = crate::test_support::socks5_chain(&one, &two);
    let mut cfg = Config::default();
    cfg.nodes.extend([a.clone(), b.clone()]);
    for (name, policy) in [
        ("cold", GroupPolicy::URLTest),
        ("lb", GroupPolicy::LoadBalance),
        ("score", GroupPolicy::Score),
    ] {
        cfg.groups.push(Group {
            name: name.into(),
            nodes: vec![a.id, b.id],
            policy,
            ..Default::default()
        });
    }
    let state = super::super::tests::configured_state(cfg).await;
    let m = state.published.load().group_manager.clone();
    let counts = m.score_budget_counters("score", SelectionNetwork::Tcp);
    let ids = state.observation.core.catalog.snapshot();
    let l = listener().await;
    let addr = l.local_addr().unwrap();
    let tls = tls(&state, [addr; 2], TIMEOUT);
    for name in ["cold", "lb"] {
        let (_, row) = response(
            state.clone(),
            json!({"type":"group","group_id":ids.groups[name]}),
            "ipv4",
        )
        .await;
        assert_eq!(row["ipv4"]["error"], "target_ambiguous");
    }
    assert!(one.requests.lock().is_empty() && two.requests.lock().is_empty());
    for (family, first, second) in [(IpVersion::V4, 1, 200), (IpVersion::V6, 200, 1)] {
        for (node, ms) in [(&a, first), (&b, second)] {
            state
                .alive_set
                .apply_signal(honk_outbound::alive::HealthSignal::ProbeSuccess(
                    node.id,
                    ProbeDomain::Tcp,
                    family,
                    Duration::from_millis(ms),
                ));
        }
    }
    // Both requests use the same local TLS listener, but distinct fixed URL/Host authorities.
    let peer = async {
        for _ in 0..2 {
            let (s, _) = tokio::time::timeout(Duration::from_secs(3), l.accept())
                .await
                .expect("expected both trace requests")
                .unwrap();
            let mut s = tls.accept(s).await.unwrap();
            let mut req = Vec::new();
            while !req.ends_with(b"\r\n\r\n") {
                req.push(s.read_u8().await.unwrap());
            }
            let v6 = String::from_utf8(req).unwrap().contains("2606:4700");
            let body = if v6 { "ip=2001:db8::1" } else { "ip=192.0.2.1" };
            s.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            s.flush().await.unwrap();
        }
    };
    let (_, (_, row)) = tokio::join!(
        peer,
        response(
            state.clone(),
            json!({"type":"group","group_id":ids.groups["cold"]}),
            "both"
        )
    );
    assert_eq!(row["ipv4"]["resolved_node_id"], a.id.to_string());
    assert_eq!(row["ipv6"]["resolved_node_id"], b.id.to_string());
    assert_eq!(row["ipv6"]["ip"], "2001:db8::1");
    assert!(
        m.get_urltest_selection_for_network("cold", SelectionNetwork::Tcp)
            .is_none()
    );
    assert_eq!(
        m.score_budget_counters("score", SelectionNetwork::Tcp),
        counts
    );
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Stall {
    Tls,
    Headers,
    Body,
}
pub(crate) async fn stalled(l: &TcpListener, tls: TlsAcceptor, where_: Stall) -> JoinHandle<()> {
    let (mut s, _) = tokio::time::timeout(Duration::from_secs(3), l.accept())
        .await
        .unwrap()
        .unwrap();
    if matches!(where_, Stall::Tls) {
        let mut b = [0; 1];
        s.read_exact(&mut b).await.unwrap();
        return tokio::spawn(wait_eof(s));
    }
    let mut s = tls.accept(s).await.unwrap();
    headers(&mut s).await;
    if matches!(where_, Stall::Body) {
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 32\r\n\r\nip=")
            .await
            .unwrap();
        s.flush().await.unwrap();
    }
    tokio::spawn(wait_eof(s))
}
async fn wait_eof(mut s: impl AsyncReadExt + Unpin) {
    let mut b = [0; 512];
    loop {
        match s.read(&mut b).await {
            Ok(0) => return,
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::ConnectionAborted
                ) =>
            {
                return;
            }
            Err(e) => panic!("unexpected peer error: {e}"),
        }
    }
}
struct ReleaseOnDrop(std::sync::mpsc::Sender<()>);
impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        let _ = self.0.send(());
    }
}
struct Child {
    started: Arc<tokio::sync::Notify>,
    finish: parking_lot::Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}
#[async_trait::async_trait]
impl TcpOutbound for Child {
    async fn dial(
        &self,
        _: &Node,
        target: SocketAddr,
        _: Option<&str>,
        _: Duration,
    ) -> anyhow::Result<ProxyStream> {
        let rx = self.finish.lock().take().unwrap();
        let started = self.started.clone();
        let scope = honk_outbound::runtime::TaskScope::capture();
        let (ready, seen) = oneshot::channel();
        scope
            .spawn(async move {
                let _ = ready.send(());
                tokio::task::block_in_place(|| {
                    started.notify_one();
                    let _ = rx.recv_timeout(Duration::from_secs(5));
                });
            })
            .unwrap();
        seen.await?;
        Ok(ProxyStream::new(
            Box::new(TcpStream::connect(target).await?),
            target,
            None,
        ))
    }
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_io_joins_before_slot_returns() {
    for place in [Stall::Tls, Stall::Headers, Stall::Body] {
        for abort in ["disconnect", "epoch", "shutdown", "deadline"] {
            let node = Node::from_share_link("socks5://127.0.0.1:1#owned").unwrap();
            let mut cfg = Config::default();
            cfg.nodes.push(node.clone());
            let mut state = super::super::tests::configured_state(cfg).await;
            let started = Arc::new(tokio::sync::Notify::new());
            let (finish, wait) = std::sync::mpsc::channel();
            let release = ReleaseOnDrop(finish);
            let mut registry = ProxyRegistry::new();
            registry.register(ProtocolEntry::new(
                node.protocol(),
                Arc::new(Child {
                    started: started.clone(),
                    finish: parking_lot::Mutex::new(Some(wait)),
                }),
            ));
            Arc::get_mut(&mut state).unwrap().proxy_registry = Arc::new(registry);
            let l = listener().await;
            let addr = l.local_addr().unwrap();
            let tls = tls(
                &state,
                [addr; 2],
                if abort == "deadline" {
                    Duration::from_millis(350)
                } else {
                    TIMEOUT
                },
            );
            let service = &state.observation.exit_ip;
            let reserved = service.capacity.clone().try_acquire_many_owned(3).unwrap();
            let request = tokio::spawn(response(state.clone(), node_target(node.id), "ipv4"));
            started.notified().await;
            let eof = stalled(&l, tls, place).await;
            let fifth = response(state.clone(), direct(), "ipv4").await;
            assert_eq!(fifth.0, 503);
            assert_eq!(fifth.1["error"]["code"], "service_unavailable");
            let drain = match abort {
                "disconnect" => {
                    request.abort();
                    None
                }
                "epoch" | "shutdown" => {
                    let s = state.clone();
                    Some(tokio::spawn(async move {
                        s.observation.exit_ip.drain(abort == "shutdown").await
                    }))
                }
                _ => None,
            };
            tokio::time::timeout(Duration::from_secs(2), eof)
                .await
                .expect("TLS peer did not see EOF/reset")
                .unwrap();
            // The remote peer is closed, but this runtime's admitted child still owns cleanup.
            tokio::time::sleep(Duration::from_millis(15)).await;
            assert_eq!(
                service.capacity.available_permits(),
                0,
                "permit returned before ephemeral close: {abort} {place:?}"
            );
            drop(release);
            if abort != "disconnect" {
                let (_, r) = request.await.unwrap();
                assert_eq!(
                    r["ipv4"]["error"],
                    if abort == "deadline" {
                        "timeout"
                    } else {
                        "cancelled"
                    }
                );
            }
            if let Some(drain) = drain {
                drain.await.unwrap();
            }
            let last = tokio::time::timeout(
                Duration::from_secs(2),
                service.capacity.clone().acquire_owned(),
            )
            .await
            .unwrap()
            .unwrap();
            drop((reserved, last));
        }
    }
}
#[tokio::test]
async fn four_real_requests_reject_fifth_and_rate_limits_do_not_queue() {
    let state = super::super::tests::state().await;
    let l = listener().await;
    let a = l.local_addr().unwrap();
    let tls = tls(&state, [a; 2], TIMEOUT);
    let mut calls = vec![];
    for _ in 0..4 {
        let r = tokio::spawn(response(state.clone(), direct(), "ipv4"));
        let eof = stalled(&l, tls.clone(), Stall::Headers).await;
        calls.push((r, eof));
    }
    assert_eq!(response(state.clone(), direct(), "ipv4").await.0, 503);
    state.observation.exit_ip.shutdown().await;
    for (r, eof) in calls {
        assert_eq!(r.await.unwrap().1["ipv4"]["error"], "cancelled");
        eof.await.unwrap();
    }
    assert_eq!(response(state, direct(), "ipv4").await.0, 503);
    let state = super::super::tests::state().await;
    for _ in 0..30 {
        assert_eq!(
            response(
                state.clone(),
                node_target(honk_config::config::BLOCK_NODE_ID),
                "ipv4"
            )
            .await
            .0,
            200
        );
    }
    let e = serve(state, query(direct(), "ipv4"), &RequestId("rate".into()))
        .await
        .unwrap_err()
        .into_response();
    assert_eq!(e.status(), 429);
    assert!(e.headers().contains_key("retry-after"));
}

#[tokio::test]
async fn native_http_disconnect_cancels_the_supplied_stream() {
    let state = super::super::tests::state().await;
    let origin = listener().await;
    let tls = tls(&state, [origin.local_addr().unwrap(); 2], TIMEOUT);
    let management = listener().await;
    let addr = management.local_addr().unwrap();
    let server = crate::native_api::NativeServer::start(management, state);
    let mut client = TcpStream::connect(addr).await.unwrap();
    let body = json!({"target":direct(),"ip_version":"ipv4"}).to_string();
    client.write_all(format!("POST {PATH} HTTP/1.1\r\nHost: 127.0.0.1:9527\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
    let eof = stalled(&origin, tls, Stall::Headers).await;
    drop(client);
    tokio::time::timeout(Duration::from_secs(2), eof)
        .await
        .expect("HTTP disconnect must not wait for the eight-second deadline")
        .unwrap();
    server.shutdown().await;
}
