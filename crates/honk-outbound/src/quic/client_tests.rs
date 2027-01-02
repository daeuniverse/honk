const SECS: fn(u64) -> Duration = Duration::from_secs;
use super::flow_control::{FLOW_CONTROL_MAX_WINDOW, apply_flow_control_profile};
use super::testutil::ServerEndpoint as Endpoint;
use super::*;
use std::sync::atomic::Ordering;

fn quic_node() -> honk_config::node::Node {
    honk_config::node::Node {
        outbound: honk_config::node::OutboundConfig::Hysteria2(Default::default()),
        ..Default::default()
    }
}

fn skip_verify_node() -> honk_config::node::Node {
    let mut node = quic_node();
    node.host = "localhost".into();
    node.tls_mut().unwrap().skip_cert_verify = true;
    node
}
#[test]
fn explicit_large_mtu_enables_gso_by_default() {
    assert!(!default_gso_enabled(1252));
    assert!(default_gso_enabled(1253));
    assert!(default_gso_enabled(1452));
}

#[test]
fn gso_batches_are_bounded() {
    assert_eq!(gso_transmit_segments(false, 64), 1);
    assert_eq!(gso_transmit_segments(true, 8), 8);
    assert_eq!(gso_transmit_segments(true, 64), MAX_QUIC_GSO_SEGMENTS);
}

#[tokio::test]
async fn client_config_rejects_invalid_pin() {
    let mut node = quic_node();
    node.name = "bad-pin".to_string();
    node.tls_mut().unwrap().pin_sha256 = Some("not-a-pin".to_string());
    let error = match client_config(&node, &[b"h3"], QuicClientOptions::default()).await {
        Ok(_) => panic!("invalid pin must fail closed"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("invalid tls_pin_sha256"));
}

#[tokio::test]
async fn real_quic_loser_connection_closes_when_fallback_wins() {
    let (first_server, first_addr) = testutil::server_endpoint(&[b"h3"], true).unwrap();
    let (second_server, second_addr) = testutil::server_endpoint(&[b"h3"], true).unwrap();
    let first_closed = tokio::spawn(async move {
        let connection = first_server.accept().await.unwrap().await.unwrap();
        connection.closed().await
    });
    let second_accepted =
        tokio::spawn(async move { second_server.accept().await.unwrap().await.unwrap() });
    let mut node = skip_verify_node();
    node.name = "quic-address-race".to_string();
    let config = client_config(&node, &[b"h3"], QuicClientOptions::default())
        .await
        .unwrap();
    let first_connection = QuicConnection::connect_marked(first_addr, config.clone(), None, None)
        .await
        .unwrap();
    let mut first_connection = Some(first_connection);
    let addrs = [first_addr, second_addr];

    let winner = crate::address_race::race_resolved_addrs_with_stagger(
        &addrs,
        Duration::from_millis(20),
        |_| false,
        |addr| {
            let held = (addr == first_addr).then(|| {
                first_connection
                    .take()
                    .expect("first address launched once")
            });
            let config = config.clone();
            async move {
                if let Some(connection) = held {
                    let _connection = connection;
                    return std::future::pending::<anyhow::Result<QuicConnection>>().await;
                }
                QuicConnection::connect_marked(addr, config, None, None).await
            }
        },
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(winner.remote_address(), second_addr);

    let second_connection = tokio::time::timeout(SECS(1), second_accepted)
        .await
        .expect("winning QUIC handshake did not reach the server")
        .unwrap();
    let _closed = tokio::time::timeout(SECS(1), first_closed)
        .await
        .expect("losing QUIC connection stayed open")
        .unwrap();
    winner.close(0, b"test complete");
    drop(second_connection);
}

async fn test_client(port: u16) -> QuicClient<()> {
    let mut node = skip_verify_node();
    node.name = "quic-test".to_string();
    node.host = "127.0.0.1".to_string();
    node.address = format!("127.0.0.1:{port}");
    node.port = port;
    let config = client_config(&node, &[b"h3"], QuicClientOptions::default())
        .await
        .unwrap();
    QuicClient::new("127.0.0.1", port, config)
}

#[tokio::test]
async fn mapped_proxy_peer_dials_ipv4_with_the_configured_tls_identity() {
    let server_config = testutil::server_config(&[b"h3"], true).unwrap();
    let config = server_config.trusted_client("localhost", 0).unwrap();
    let endpoint = Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let remote = endpoint.local_addr().unwrap();
    let accepted = async { endpoint.accept().await.unwrap().await.unwrap() };
    let client = QuicClient::new("::ffff:127.0.0.1", remote.port(), config);
    let timeout = SECS(2);
    let (dialed, server) = tokio::time::timeout(timeout, async {
        tokio::join!(
            client.connection_with(timeout, |_| async { Ok(()) }),
            accepted
        )
    })
    .await
    .unwrap();
    let (conn, _state) = dialed.unwrap();
    assert_eq!(conn.remote_address(), remote);
    let observed = server.remote_address().ip();
    assert_eq!(
        observed,
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
    );
}

#[test]
fn canonical_direct_peer_preserves_native_ipv6_scope_and_flowinfo() {
    let addr = std::net::SocketAddrV6::new("fe80::1".parse().unwrap(), 443, 7, 3).into();
    assert_eq!(super::canonical_direct_peer(addr), addr);
}

#[tokio::test]
async fn closed_proxy_stream_is_node_failure_but_end_to_end_quic_is_not() {
    use crate::group::ScoreOutcome;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (endpoint, addr) = testutil::server_endpoint(&[b"h3"], true).unwrap();
    let accepted = tokio::spawn({
        let endpoint = endpoint.clone();
        async move { endpoint.accept().await.unwrap().await.unwrap() }
    });
    let client = test_client(addr.port()).await;
    let (conn, _) = client
        .connection_with(SECS(1), |_| async { Ok(()) })
        .await
        .unwrap();
    let server_conn = accepted.await.unwrap();
    let (_raw_send, mut raw_recv) = conn.open_bi().await.unwrap();
    let (send, recv) = conn.open_bi().await.unwrap();
    let mut stream = QuicBiStream::new(send, recv);
    server_conn.close(0, b"carrier closed");

    let raw = AsyncReadExt::read(&mut raw_recv, &mut [0])
        .await
        .unwrap_err();
    let observed = ScoreOutcome::from_io_error(&raw);
    assert_eq!(observed, ScoreOutcome::Io(raw.kind()));
    let error = stream.read(&mut [0]).await.unwrap_err();
    assert_eq!(error.kind(), raw.kind());
    let observed = ScoreOutcome::from_io_error(&error);
    assert_eq!(observed, ScoreOutcome::NodeFailure);
    let error = stream.write_all(b"request").await.unwrap_err();
    let observed = ScoreOutcome::from_io_error(&error);
    assert_eq!(observed, ScoreOutcome::NodeFailure);
    let mut chunks = [bytes::Bytes::from_static(b"request")];
    let error = std::future::poll_fn(|cx| stream.poll_write_chunks(cx, &mut chunks))
        .await
        .unwrap_err();
    let observed = ScoreOutcome::from_io_error(&error);
    assert_eq!(observed, ScoreOutcome::NodeFailure);
    endpoint.close(0, b"test complete");
}

#[tokio::test]
async fn locally_closed_proxy_stream_is_not_node_failure() {
    use crate::group::ScoreOutcome;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (endpoint, addr) = testutil::server_endpoint(&[b"h3"], true).unwrap();
    let accepted = tokio::spawn({
        let endpoint = endpoint.clone();
        async move { endpoint.accept().await.unwrap().await.unwrap() }
    });
    let client = test_client(addr.port()).await;
    let (conn, _) = client
        .connection_with(SECS(1), |_| async { Ok(()) })
        .await
        .unwrap();
    let _server_conn = accepted.await.unwrap();
    let (send, recv) = conn.open_bi().await.unwrap();
    let mut stream = QuicBiStream::new(send, recv);
    conn.close(0, b"local close");

    let read_err = stream.read(&mut [0]).await.unwrap_err();
    let observed = ScoreOutcome::from_io_error(&read_err);
    assert_ne!(observed, ScoreOutcome::NodeFailure);
    let write_err = stream.write_all(b"request").await.unwrap_err();
    let observed = ScoreOutcome::from_io_error(&write_err);
    assert_ne!(observed, ScoreOutcome::NodeFailure);
    endpoint.close(0, b"test complete");
}

#[derive(Debug, Default)]
struct TestConnState {
    open: Arc<std::sync::atomic::AtomicUsize>,
    path_health: Arc<QuicPathHealth>,
}

impl QuicConnState for TestConnState {
    fn touch(&self) {}

    fn open_counter(&self) -> &Arc<std::sync::atomic::AtomicUsize> {
        &self.open
    }

    fn enable_telemetry(&self) {}

    fn path_health(&self) -> &Arc<QuicPathHealth> {
        &self.path_health
    }
}

async fn test_client_state(port: u16) -> QuicClient<TestConnState> {
    let mut node = skip_verify_node();
    node.name = "quic-warm-start".to_string();
    node.host = "127.0.0.1".to_string();
    node.address = format!("127.0.0.1:{port}");
    node.port = port;
    let config = client_config(&node, &[b"h3"], QuicClientOptions::default())
        .await
        .unwrap();
    QuicClient::new("127.0.0.1", port, config)
}

#[tokio::test]
async fn warm_quic_starts_feedback_before_blocked_stream_open() {
    let (endpoint, addr) = testutil::server_endpoint(&[b"h3"], true).unwrap();
    let accepted = tokio::spawn({
        let endpoint = endpoint.clone();
        async move { endpoint.accept().await.unwrap().await.unwrap() }
    });
    let client = Arc::new(test_client_state(addr.port()).await);
    let generation = Arc::new(
        crate::runtime::OutboundRuntimeRegistry::build_reusing(&[], 1, None)
            .unwrap()
            .0,
    );
    generation
        .scope_dials(client.connection_with(SECS(1), |_| async {
            Ok::<_, anyhow::Error>(TestConnState::default())
        }))
        .await
        .unwrap();
    let server = accepted.await.unwrap();

    let feedback_started = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let open_entered = Arc::new(tokio::sync::Notify::new());
    let release_open = Arc::new(tokio::sync::Notify::new());
    let task = {
        let client = client.clone();
        let generation = generation.clone();
        let feedback_started = feedback_started.clone();
        let open_entered = open_entered.clone();
        let release_open = release_open.clone();
        tokio::spawn(async move {
            generation
                .dial_scope(move || feedback_started.store(true, Ordering::Release))
                .scope(dial_quic_stream(
                    &client,
                    |timeout| {
                        let client = client.clone();
                        async move {
                            client
                                .connection_with(timeout, |_| async {
                                    Ok::<_, anyhow::Error>(TestConnState::default())
                                })
                                .await
                        }
                    },
                    SECS(1),
                    move |_conn| {
                        let open_entered = open_entered.clone();
                        let release_open = release_open.clone();
                        async move {
                            open_entered.notify_one();
                            release_open.notified().await;
                            Err(anyhow::anyhow!("released test stream open"))
                        }
                    },
                    |_| false,
                    "test",
                ))
                .await
        })
    };

    tokio::time::timeout(SECS(1), open_entered.notified())
        .await
        .expect("warm QUIC stream open did not start");
    assert!(feedback_started.load(Ordering::Acquire));
    release_open.notify_one();
    assert!(task.await.unwrap().is_err());
    client.force_close().await;
    drop(server);
    endpoint.close(0, b"test complete");
}

fn spawn_accept_loop(endpoint: Endpoint) {
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                let _ = incoming.await;
            });
        }
    });
}

#[tokio::test]
async fn adaptive_profile_updates_live_connection_windows() {
    const MIB: u64 = 1 << 20;
    let (endpoint, addr) = testutil::server_endpoint(&[b"h3"], true).unwrap();
    let accepted = tokio::spawn({
        let endpoint = endpoint.clone();
        async move { endpoint.accept().await.unwrap().await.unwrap() }
    });
    let mut node = skip_verify_node();
    node.host = "127.0.0.1".to_string();
    node.address = format!("127.0.0.1:{}", addr.port());
    node.port = addr.port();
    let config = client_config(
        &node,
        &[b"h3"],
        QuicClientOptions {
            stream_window: 8 * MIB,
            conn_window: 8 * MIB,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let slot = crate::runtime::QuicRuntime::new(false, Default::default());
    let profiles = slot.flow_control_profiles();
    let client = QuicClient::for_runtime("127.0.0.1", addr.port(), config, Some((&slot, false)));
    drop(slot);
    let (conn, state) = client
        .connection_with(SECS(1), |_| async { Ok::<(), anyhow::Error>(()) })
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&profiles, &client.flow_control_profiles));
    assert_eq!(Arc::strong_count(&profiles), 3);
    let server = accepted.await.unwrap();
    let profile = AdaptiveFlowProfile {
        connection_receive_floor: 16 * MIB,
        stream_receive_floor: 16 * MIB,
        ..Default::default()
    };

    apply_flow_control_profile(&conn, &conn.stats(), &profile);
    let (_send, _recv) = conn.open_bi().await.unwrap();
    let stats = conn.stats();
    for window in [stats.stream_window, stats.receive_window] {
        assert!((16 * MIB..=FLOW_CONTROL_MAX_WINDOW).contains(&window));
    }
    let lower = AdaptiveFlowProfile {
        connection_receive_floor: 8 * MIB,
        stream_receive_floor: 8 * MIB,
        ..Default::default()
    };
    apply_flow_control_profile(&conn, &stats, &lower);
    let (_send, _recv) = conn.open_bi().await.unwrap();
    let after = conn.stats();
    assert!((stats.stream_window..=FLOW_CONTROL_MAX_WINDOW).contains(&after.stream_window));
    assert!((stats.receive_window..=FLOW_CONTROL_MAX_WINDOW).contains(&after.receive_window));
    drop(client);
    assert_eq!(Arc::strong_count(&profiles), 2);
    drop(state);
    tokio::time::timeout(SECS(2), async {
        while Arc::strong_count(&profiles) != 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("adaptive monitor outlived its flow state");

    conn.close(0, b"test complete");
    endpoint.close(0, b"test complete");
    drop(server);
}

#[tokio::test]
async fn closed_connection_tracking_is_pruned_while_flow_state_lives() {
    let (endpoint, addr) = testutil::server_endpoint(&[b"h3"], true).unwrap();
    let accepted = tokio::spawn({
        let endpoint = endpoint.clone();
        async move { endpoint.accept().await.unwrap().await.unwrap() }
    });
    let client = test_client(addr.port()).await;
    let (conn, flow_state) = client
        .connection_with(SECS(1), |_| async { Ok::<(), anyhow::Error>(()) })
        .await
        .unwrap();
    let server = accepted.await.unwrap();
    assert_eq!(client.connections.lock().len(), 1);

    let dial_lock = client.state.lock().await;
    server.close(0, b"peer closed first");
    conn.closed().await;
    tokio::time::timeout(SECS(2), async {
        loop {
            if client.connections.lock().is_empty() {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("closed connection remained in client tracking");
    drop(dial_lock);

    drop(flow_state);
    client.force_close().await;
    endpoint.close(0, b"test complete");
    drop(server);
}

#[tokio::test]
async fn last_flow_closes_uncached_connection_synchronously() {
    let (endpoint, addr) = testutil::server_endpoint(&[b"h3"], true).unwrap();
    let client = test_client(addr.port()).await;
    for invalidate in [true, false] {
        let (dial, server) = tokio::join!(
            client.connection_with(SECS(1), |_| async { Ok(()) }),
            async { endpoint.accept().await.unwrap().await.unwrap() },
        );
        let (conn, owner) = dial.unwrap();
        if invalidate {
            client.invalidate(&conn).await;
        } else {
            client.release_cached().await;
        }
        assert!(conn.close_reason().is_none());
        drop(owner);
        let observed = conn.close_reason();
        assert!(matches!(observed, Some(ConnectionError::LocallyClosed)));
        let peer_close = tokio::time::timeout(SECS(2), server.closed())
            .await
            .unwrap();
        assert!(
            matches!(peer_close, ConnectionError::ApplicationClosed { error_code: 0, reason } if reason.as_ref() == b"state dropped")
        );
        assert!(client.connections.lock().is_empty());
    }
}

#[tokio::test]
async fn dead_warm_quic_reconnect_waits_for_limit_one() {
    let (endpoint, addr) = testutil::server_endpoint(&[b"h3"], true).unwrap();
    let client = Arc::new(test_client(addr.port()).await);
    let generation = Arc::new(
        crate::runtime::OutboundRuntimeRegistry::build_reusing(&[], 1, None)
            .unwrap()
            .0,
    );
    let first_accept = tokio::spawn({
        let endpoint = endpoint.clone();
        async move { endpoint.accept().await.unwrap().await.unwrap() }
    });
    let (first, _) = generation
        .scope_dials(client.connection_with(SECS(1), |_| async { Ok::<(), anyhow::Error>(()) }))
        .await
        .unwrap();
    let first_server = first_accept.await.unwrap();
    first.close(0, b"replace");
    client.invalidate(&first).await;

    let held = generation.acquire_dial_permit().await;
    let reconnect = tokio::spawn({
        let client = client.clone();
        let generation = generation.clone();
        async move {
            generation
                .scope_dials(
                    client.connection_with(SECS(1), |_| async { Ok::<(), anyhow::Error>(()) }),
                )
                .await
        }
    });
    assert!(
        tokio::time::timeout(Duration::from_millis(50), endpoint.accept())
            .await
            .is_err(),
        "dead cached QUIC reconnect bypassed the physical dial limit"
    );

    drop(held);
    let incoming = tokio::time::timeout(SECS(1), endpoint.accept())
        .await
        .expect("admitted QUIC reconnect sent no Initial")
        .expect("server endpoint closed");
    let second_accept = tokio::spawn(async move { incoming.await.unwrap() });
    let (second, _) = tokio::time::timeout(SECS(1), reconnect)
        .await
        .expect("admitted QUIC reconnect did not finish")
        .unwrap()
        .unwrap();
    let second_server = second_accept.await.unwrap();

    second.close(0, b"test complete");
    client.force_close().await;
    endpoint.close(0, b"test complete");
    drop((first_server, second_server));
}

#[tokio::test]
async fn force_close_covers_connection_cached_by_in_flight_dial() {
    let (endpoint, addr) = testutil::server_endpoint(&[b"h3"], true).unwrap();
    spawn_accept_loop(endpoint);
    let client = Arc::new(test_client(addr.port()).await);

    // Park the dial inside its setup closure: it holds the single-flight
    // state lock with the handshake already completed.
    let (setup_entered, entered) = tokio::sync::oneshot::channel::<()>();
    let (release_setup, release) = tokio::sync::oneshot::channel::<()>();
    let dial = tokio::spawn({
        let client = client.clone();
        async move {
            client
                .connection_with(SECS(5), move |_conn| async move {
                    let _ = setup_entered.send(());
                    let _ = release.await;
                    Ok::<(), anyhow::Error>(())
                })
                .await
        }
    });
    entered.await.unwrap();

    let closer = tokio::spawn({
        let client = client.clone();
        async move { client.force_close().await }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!closer.is_finished());

    let _ = release_setup.send(());
    let (conn, _) = dial.await.unwrap().unwrap();
    closer.await.unwrap();
    assert!(conn.close_reason().is_some());
    assert!(
        client
            .connection_with(SECS(1), |_conn| async { Ok::<(), anyhow::Error>(()) })
            .await
            .is_err(),
        "a closed client rejects new dials"
    );
}

#[cfg(feature = "socket-protect")]
#[tokio::test]
async fn network_release_does_not_wait_for_or_publish_a_stale_dial() {
    use futures_util::FutureExt as _;
    if crate::bootstrap::run_global_test_in_child(
        "quic::client_tests::network_release_does_not_wait_for_or_publish_a_stale_dial",
    ) {
        return;
    }
    let (server, addr) = testutil::server_endpoint(&[b"h3"], true).unwrap();
    spawn_accept_loop(server);
    let client = Arc::new(test_client(addr.port()).await);
    let (entered, parked) = tokio::sync::oneshot::channel();
    let (resume, wait) = tokio::sync::oneshot::channel();
    let dial = tokio::spawn({
        let client = client.clone();
        async move {
            client
                .connection_with(SECS(5), |conn| async move {
                    entered.send(conn).unwrap();
                    wait.await?;
                    Ok(())
                })
                .await
        }
    });
    let conn = parked.await.unwrap();
    let premature = client.state.lock().await.socket.is_some();
    crate::util::advance_network_epoch();
    assert!(client.release_cached().now_or_never().is_some());
    resume.send(()).unwrap();
    let err = dial.await.unwrap().unwrap_err();
    assert!(crate::util::has_socket_protection_error(&err));
    assert!(conn.close_reason().is_some());
    let state = client.state.lock().await;
    assert!(state.conn.is_none() && state.socket.is_none());
    assert!(!premature, "endpoint escaped before setup completed");
}

#[tokio::test]
async fn release_cached_keeps_client_reusable_for_a_fresh_connection() {
    let (endpoint, addr) = testutil::server_endpoint(&[b"h3"], true).unwrap();
    spawn_accept_loop(endpoint);
    let client = test_client(addr.port()).await;
    let (first, _) = client
        .connection_with(SECS(5), |_conn| async { Ok::<(), anyhow::Error>(()) })
        .await
        .unwrap();

    client.release_cached().await;
    let state = client.state.lock().await;
    assert!(state.conn.is_none());
    assert!(!state.closed);
    drop(state);

    let (second, _) = client
        .connection_with(SECS(5), |_conn| async { Ok::<(), anyhow::Error>(()) })
        .await
        .unwrap();
    assert_ne!(first.stable_id(), second.stable_id());
    client.force_close().await;
    assert!(first.close_reason().is_some());
    assert!(second.close_reason().is_some());
}

#[tokio::test]
async fn redial_after_carrier_loss_binds_a_fresh_local_port() {
    let (endpoint, addr) = testutil::server_endpoint(&[b"h3"], true).unwrap();
    let (ports_tx, mut ports) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let ports_tx = ports_tx.clone();
            tokio::spawn(async move {
                if let Ok(conn) = incoming.await {
                    let _ = ports_tx.send(conn.remote_address().port());
                    conn.closed().await;
                }
            });
        }
    });
    let client = test_client(addr.port()).await;
    let dial = || client.connection_with(SECS(5), |_conn| async { Ok::<(), anyhow::Error>(()) });

    let (first, _) = dial().await.unwrap();
    let first_port = ports.recv().await.unwrap();
    // A stream open that fails on a half-dead connection invalidates it.
    client.invalidate(&first).await;
    let (second, _) = dial().await.unwrap();
    assert_ne!(second.stable_id(), first.stable_id());
    let second_port = ports.recv().await.unwrap();
    assert_ne!(second_port, first_port);

    // The path watchdog or an idle timeout closes the cached connection.
    second.close(0, b"QUIC path stalled");
    let (third, _) = dial().await.unwrap();
    assert_ne!(third.stable_id(), second.stable_id());
    assert_ne!(ports.recv().await.unwrap(), second_port);
    client.force_close().await;
}

/// A cold-node health probe dials QUIC through an ephemeral runtime;
/// closing it must deterministically close the cached connection and
/// endpoint driver (drop-alone is not relied upon).
struct ProbeClient(QuicClient<()>);
#[async_trait::async_trait]
impl crate::runtime::QuicRuntimeClient for ProbeClient {
    fn into_erased(self: Arc<Self>) -> Arc<dyn std::any::Any + Send + Sync> {
        self
    }
    async fn force_close(&self) {
        self.0.force_close().await;
    }
    async fn release_warm(&self) {
        self.0.release_cached().await;
    }
}

fn tuic_test_node() -> honk_config::node::Node {
    let mut node = honk_config::node::Node {
        name: "tuic-ephemeral".into(),
        address: "127.0.0.1:443".into(),
        host: "127.0.0.1".into(),
        port: 443,
        outbound: honk_config::node::OutboundConfig::Tuic(honk_config::node::TuicConfig {
            uuid: Some("00000000-0000-4000-8000-000000000001".into()),
            ..Default::default()
        }),
        ..Default::default()
    };
    node.id = node.derive_id();
    node
}

fn tuic_ephemeral() -> Arc<crate::runtime::NodeRuntime> {
    crate::runtime::NodeRuntime::try_ephemeral(&tuic_test_node()).unwrap()
}

async fn probe_client(
    runtime: &crate::runtime::NodeRuntime,
    port: u16,
) -> (Arc<ProbeClient>, QuicConnection) {
    let crate::runtime::ProtocolRuntime::Quic(quic) = &runtime.runtime else {
        panic!("tuic runtime expected");
    };
    let client: Arc<ProbeClient> = quic
        .client(|| async { Ok(Arc::new(ProbeClient(test_client(port).await))) })
        .await
        .unwrap();
    let (conn, _) = client
        .0
        .connection_with(SECS(5), |_conn| async { Ok::<(), anyhow::Error>(()) })
        .await
        .unwrap();
    (client, conn)
}

#[tokio::test]
async fn ephemeral_runtime_close_shuts_quic_client() {
    let (endpoint, addr) = testutil::server_endpoint(&[b"h3"], true).unwrap();
    spawn_accept_loop(endpoint);
    let runtime = tuic_ephemeral();
    let (_client, conn) = probe_client(&runtime, addr.port()).await;
    assert!(conn.close_reason().is_none());
    assert!(runtime.is_warm_or_stateless_for(crate::proxy::WarmRequirement::Session));

    runtime.close().await;
    assert!(conn.close_reason().is_some());
    assert!(!runtime.is_warm_or_stateless_for(crate::proxy::WarmRequirement::Session));
}

/// A probe future dropped mid-flight (outer timeout / task abort) never
/// runs the explicit close; the guard's Drop must still close the cached
/// connection and endpoint driver.
#[tokio::test]
async fn ephemeral_guard_releases_quic_client_when_probe_is_aborted() {
    use crate::runtime::NodeRuntime;

    let (endpoint, addr) = testutil::server_endpoint(&[b"h3"], true).unwrap();
    spawn_accept_loop(endpoint);
    let (conn_tx, conn_rx) = tokio::sync::oneshot::channel();
    let probe = tokio::spawn(async move {
        let guard = NodeRuntime::try_ephemeral_guarded(&tuic_test_node()).unwrap();
        let runtime = guard.runtime();
        let (_client, conn) = probe_client(&runtime, addr.port()).await;
        let _ = conn_tx.send(conn);
        std::future::pending::<()>().await;
    });
    let conn = conn_rx.await.unwrap();
    probe.abort();
    let _ = probe.await;

    tokio::time::timeout(SECS(5), async {
        while conn.close_reason().is_none() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the guard Drop must drive the QUIC close after abort");
}

async fn close_after_accept(
    mut guard: crate::runtime::EphemeralRuntimeGuard,
    accepted_rx: tokio::sync::oneshot::Receiver<()>,
) {
    tokio::time::timeout(SECS(5), accepted_rx)
        .await
        .unwrap()
        .unwrap();
    guard.close().await.unwrap();
}

#[tokio::test]
async fn qb1_close_order() {
    let guard = crate::runtime::NodeRuntime::try_ephemeral_guarded(&tuic_test_node()).unwrap();
    let runtime = guard.runtime();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let mut close = std::pin::pin!(close_after_accept(guard, rx));
    assert!(futures_util::poll!(&mut close).is_pending());
    assert!(runtime.scope_tasks(async { Ok(()) }).await.is_ok());
    tx.send(()).unwrap();
    close.await;
    assert!(runtime.scope_tasks(async { Ok(()) }).await.is_err());
}

#[tokio::test]
async fn native_ephemeral_close_waits_for_quic_endpoint_idle() {
    let (server_endpoint, addr) = testutil::server_endpoint(&[b"h3"], true).unwrap();
    let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
    let peer = tokio::spawn(async move {
        let connection = server_endpoint.accept().await.unwrap().await.unwrap();
        accepted_tx.send(()).unwrap();
        connection.closed().await;
    });
    let guard = crate::runtime::NodeRuntime::try_ephemeral_guarded(&tuic_test_node()).unwrap();
    let runtime = guard.runtime();
    let (_client, connection) = runtime
        .scope_tasks(async { Ok(probe_client(&runtime, addr.port()).await) })
        .await
        .unwrap();
    let local = connection.shared_local_addr();
    assert!(std::net::UdpSocket::bind(local).is_err());
    close_after_accept(guard, accepted_rx).await;
    assert!(connection.close_reason().is_some());
    std::net::UdpSocket::bind(local).unwrap();
    peer.await.unwrap();
}

#[tokio::test]
async fn native_close_drains_endpoint_from_cancelled_unpublished_handshake() {
    let blackhole = loopback_udp().await;
    let mut guard = crate::runtime::NodeRuntime::try_ephemeral_guarded(&tuic_test_node()).unwrap();
    let runtime = guard.runtime();
    let client = test_client(blackhole.local_addr().unwrap().port()).await;
    let mut probe = Box::pin(runtime.scope_tasks(
        client.connection_with(SECS(5), |_conn| async { Ok::<(), anyhow::Error>(()) }),
    ));
    let mut packet = [0; 1500];
    let local = tokio::select! { result=&mut probe => panic!("premature setup: {result:?}"), r=blackhole.recv_from(&mut packet)=>r.unwrap().1 };
    drop(probe);
    guard.close().await.unwrap();
    std::net::UdpSocket::bind(local).unwrap();
}

#[tokio::test]
async fn native_production_close_drains_cancelled_quic_handshake() {
    let blackhole = loopback_udp().await;
    let node = tuic_test_node();
    let generation = crate::runtime::OutboundRuntimeRegistry::build_reusing_with_dial_ceiling(
        std::slice::from_ref(&node),
        1,
        1,
        1,
        true,
        None,
    )
    .unwrap()
    .0;
    let runtime = generation.get(&node.id).unwrap();
    let client = runtime
        .quic_client(|| async {
            let client = test_client(blackhole.local_addr().unwrap().port()).await;
            Ok(Arc::new(ProbeClient(client)))
        })
        .await
        .unwrap();
    let mut dial = Box::pin(
        client
            .0
            .connection_with(SECS(5), |_conn| async { Ok::<(), anyhow::Error>(()) }),
    );
    let mut packet = [0; 1500];
    let local = tokio::select! { result=&mut dial => panic!("premature setup: {result:?}"), r=blackhole.recv_from(&mut packet)=>r.unwrap().1 };
    drop(dial);
    generation.shutdown().await;
    std::net::UdpSocket::bind(local).unwrap();
    assert!(
        client
            .0
            .connection_with(SECS(5), |_conn| async { Ok::<(), anyhow::Error>(()) })
            .await
            .is_err()
    );
}

#[tokio::test]
async fn observed_quic_reuse_is_not_a_physical_attempt_and_cancel_settles_once() {
    use crate::runtime::flow_observation::{FlowContext, FlowEvent, FlowObserver};
    let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let observe = |flow_id| {
        let events = events.clone();
        FlowObserver::new(
            FlowContext {
                flow_id,
                generation: 1,
                attempt_id: Some(uuid::Uuid::new_v4()),
                lookup_id: None,
                dns_purpose: "proxy_server",
            },
            Arc::new(move |context, event| events.lock().push((context, event))),
        )
    };
    let first = observe(uuid::Uuid::new_v4());
    let second = observe(uuid::Uuid::new_v4());
    let (endpoint, address) = testutil::server_endpoint(&[b"h3"], true).unwrap();
    let accepted = tokio::spawn({
        let endpoint = endpoint.clone();
        async move { endpoint.accept().await.unwrap().await.unwrap() }
    });
    let client = test_client(address.port()).await;
    let (connection, _) = first
        .scope(client.connection_with(SECS(2), |_| async { Ok(()) }))
        .await
        .unwrap();
    let server = accepted.await.unwrap();
    let (reused, _) = second
        .scope(client.connection_with(SECS(2), |_| async {
            panic!("cached connection must not run setup")
        }))
        .await
        .unwrap();
    assert_eq!(connection.stable_id(), reused.stable_id());
    {
        let events = events.lock();
        let physical: Vec<_> = events
            .iter()
            .filter_map(|(context, event)| match event {
                FlowEvent::Transport {
                    attempt_id, status, ..
                } => Some((context, attempt_id, status.as_str())),
                _ => None,
            })
            .collect();
        assert_eq!(physical.len(), 2);
        assert_eq!(physical[0].2, "started");
        assert_eq!(physical[1].2, "succeeded");
        assert_eq!(physical[0].1, physical[1].1);
        assert_ne!(Some(*physical[0].1), physical[0].0.attempt_id);
        assert!(
            physical
                .iter()
                .all(|(context, _, _)| context.flow_id == first.context().flow_id)
        );
        assert!(events.iter().any(|(context, event)| {
            context.flow_id == second.context().flow_id
                && matches!(event, FlowEvent::TransportAttached { server_addr: Some(addr), .. } if *addr == address)
        }));
        assert!(!events.iter().any(|(_, event)| matches!(
            event,
            FlowEvent::Milestone {
                milestone: crate::runtime::flow_observation::Milestone::TargetConfirmed
                    | crate::runtime::flow_observation::Milestone::TargetRequestSent
            }
        )));
    }
    connection.close(0, b"finished");
    drop(server);
    client.force_close().await;
    endpoint.close(0, b"finished");

    events.lock().clear();
    let blackhole = loopback_udp().await;
    let client = test_client(blackhole.local_addr().unwrap().port()).await;
    let mut pending = Box::pin(first.scope(client.connection_with(SECS(10), |_| async { Ok(()) })));
    let mut packet = [0; 2048];
    tokio::select! {
        _ = &mut pending => panic!("blackhole handshake unexpectedly completed"),
        result = blackhole.recv(&mut packet) => { result.unwrap(); }
    }
    drop(pending);
    let physical: Vec<_> = events
        .lock()
        .iter()
        .filter_map(|(_, event)| match event {
            FlowEvent::Transport {
                attempt_id, status, ..
            } => Some((*attempt_id, status.as_str())),
            _ => None,
        })
        .collect();
    assert_eq!(physical.len(), 2);
    assert_eq!(physical[0].0, physical[1].0);
    assert_eq!((physical[0].1, physical[1].1), ("started", "cancelled"));
    client.force_close().await;
}

#[tokio::test]
async fn synchronous_quic_start_failure_settles_one_failed_attempt() {
    use crate::runtime::flow_observation::{
        FlowContext, FlowEvent, FlowObserver, TransportError, TransportStatus,
    };

    let peer = loopback_udp().await;
    let remote = peer.local_addr().unwrap();
    let owner = Arc::new(crate::runtime::TaskOwner::production());
    let client = owner.task_scope().scope(test_client(remote.port())).await;
    owner.close().await;

    let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let observer = FlowObserver::new(
        FlowContext {
            flow_id: uuid::Uuid::new_v4(),
            generation: 1,
            attempt_id: None,
            lookup_id: None,
            dns_purpose: "proxy_server",
        },
        Arc::new({
            let events = events.clone();
            move |_, event| {
                if let FlowEvent::Transport {
                    attempt_id,
                    server_addr,
                    status,
                    error,
                    ..
                } = event
                {
                    events.lock().push((attempt_id, server_addr, status, error));
                }
            }
        }),
    );
    let failure = observer
        .scope(client.connection_with(SECS(1), |_| async {
            panic!("retired task owner must fail before protocol setup")
        }))
        .await
        .unwrap_err();
    let observed = failure.downcast_ref::<std::io::Error>().unwrap().kind();
    assert_eq!(observed, std::io::ErrorKind::Interrupted);
    let events = events.lock();
    let [
        (started, started_peer, started_status, started_error),
        (finished, finished_peer, finished_status, finished_error),
    ] = events.as_slice()
    else {
        panic!("expected one failed physical attempt, got {events:?}");
    };
    assert_eq!(started, finished);
    assert_eq!(
        (*started_peer, *started_status, *started_error),
        (Some(remote), TransportStatus::Started, None)
    );
    assert_eq!(
        (*finished_peer, *finished_status, *finished_error),
        (
            Some(remote),
            TransportStatus::Failed,
            Some(TransportError::QuicConnectFailed),
        )
    );
}

#[cfg(feature = "socket-protect")]
#[tokio::test]
async fn network_policy_refuses_quic_before_handshake() {
    if crate::bootstrap::run_global_test_in_child(
        "quic::client_tests::network_policy_refuses_quic_before_handshake",
    ) {
        return;
    }
    let socket = loopback_udp().await;
    let client = Arc::new(test_client(socket.local_addr().unwrap().port()).await);
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let c = calls.clone();
    let holder = client.clone();
    crate::util::protect_tests::install(move |_| {
        assert!(holder.state.try_lock().is_ok());
        c.fetch_add(1, Ordering::SeqCst);
        Err(io::Error::from_raw_os_error(libc::EPERM))
    });
    let error = client
        .connection_with(SECS(1), |_| async { Ok(()) })
        .await
        .unwrap_err();
    assert!(error.chain().any(|e| {
        e.downcast_ref::<io::Error>()
            .is_some_and(crate::util::socket_protection_refused)
    }));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(
        tokio::time::timeout(Duration::from_millis(20), socket.recv_from(&mut [0; 64]))
            .await
            .is_err()
    );
}

async fn loopback_udp() -> tokio::net::UdpSocket {
    tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap()
}
