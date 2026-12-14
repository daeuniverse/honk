use super::*;
use crate::control::tests::{
    store_active_tcp_flow,
    support::{
        TestRetirement, UdpTestHandler, UdpTestMode, UdpTestReplySocketFactory, bytes_of,
        dns_query_payload, test_dns_forwarder, udp_test_node,
    },
};
use crate::control::udp_endpoint::{RawDnsRoute, queue_now};
use crate::ebpf::UdpFlowOwner;
use crate::native_api::{NativeServer, NativeState};
use honk_datapath::ScopeId;
use honk_outbound::proxy::{ProtocolEntry, direct::DirectHandler};
use serde_json::Value;
use std::{
    sync::atomic::Ordering,
    time::{Instant, SystemTime},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn tcp_exchange(
    handle: &ControlPlaneHandle,
    listener: &TcpListener,
    mut client: TcpStream,
    accepted: TcpStream,
    src: SocketAddr,
    request: &[u8],
) -> anyhow::Result<(
    TcpStream,
    TcpStream,
    tokio::task::JoinHandle<anyhow::Result<()>>,
)> {
    store_active_tcp_flow(handle, listener.local_addr()?, src).await?;
    let tcp = handle.clone();
    let task = tokio::spawn(async move { tcp.serve_connection(accepted, src).await });
    client.write_all(request).await?;
    let (mut upstream, _) = listener.accept().await?;
    let mut received = vec![0; request.len()];
    upstream.read_exact(&mut received).await?;
    assert_eq!(received, request);
    upstream.write_all(b"reply").await?;
    let mut reply = [0; 5];
    client.read_exact(&mut reply).await?;
    assert_eq!(&reply, b"reply");
    Ok((client, upstream, task))
}

async fn udp_admit(
    handle: &ControlPlaneHandle,
    src: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
    raw: Option<RawDnsRoute<&str>>,
    initial_slot: Option<u32>,
) -> anyhow::Result<()> {
    let owner = if initial_slot.is_some() {
        UdpFlowOwner::packet()
    } else {
        UdpFlowOwner::new(0, None)?
    };
    let pool = &handle.udp_pool;
    let EndpointReservation::Initializing(mut lease) = pool.reserve_or_enqueue_at(
        ScopeId::HOST,
        src,
        dst,
        payload,
        raw,
        owner,
        pool.initialization_epoch(),
        Arc::new(tokio::sync::Semaphore::new(1)).try_acquire_owned()?,
        queue_now(),
        &handle.stats,
    ) else {
        panic!("fresh UDP tuple refused")
    };
    if let Some(slot) = initial_slot {
        let snapshot = handle
            .prepare_packet_routing_snapshot(None, src, dst, "udp", 0, None, None, (false, None))
            .await?;
        assert_eq!(
            snapshot
                .decision
                .rule_traffic(snapshot.published.generation),
            Some((handle.published.load().generation, slot))
        );
        lease.packet_routing = Some(Box::new(snapshot));
        lease.packet_dscp = Some(0);
    }
    handle.serve_udp_connection(lease).await
}

async fn udp_exchange(
    handle: &ControlPlaneHandle,
    upstream: &UdpSocket,
    payload: &[u8],
    initial_slot: Option<u32>,
) -> anyhow::Result<UdpSocket> {
    let client = UdpSocket::bind("127.0.0.1:0").await?;
    udp_admit(
        handle,
        client.local_addr()?,
        upstream.local_addr()?,
        payload,
        None,
        initial_slot,
    )
    .await?;
    let mut bytes = vec![0; payload.len().max(3)];
    let (len, relay) = upstream.recv_from(&mut bytes).await?;
    assert_eq!(&bytes[..len], payload);
    upstream.send_to(b"ack", relay).await?;
    let len = client.recv(&mut bytes).await?;
    assert_eq!(&bytes[..len], b"ack");
    Ok(client)
}

async fn fixed_dns_exchange(
    handle: &ControlPlaneHandle,
    client: &UdpSocket,
    user_rule: Option<u32>,
) -> anyhow::Result<(u64, u64)> {
    let mut query = dns_query_payload();
    let src = client.local_addr()?;
    udp_admit(
        handle,
        src,
        "127.0.0.1:53".parse()?,
        &query,
        Some(RawDnsRoute::Group("fixed-dns")),
        user_rule,
    )
    .await?;
    let mut answer = vec![0; query.len()];
    assert_eq!(client.recv(&mut answer).await?, query.len());
    query[2] |= 0x80;
    assert_eq!(answer, query);
    let bytes = (query.len() as u64, answer.len() as u64);
    wait_bytes(&handle.connection_tracker, src, bytes).await;
    Ok(bytes)
}

async fn wait_bytes(tracker: &ConnectionTracker, src: SocketAddr, size: (u64, u64)) -> uuid::Uuid {
    loop {
        let mut id = None;
        tracker.visit(|entry| {
            if entry.source == src
                && (
                    entry.upload.load(Ordering::Relaxed),
                    entry.download.load(Ordering::Relaxed),
                ) == size
            {
                id = Some(entry.id);
            }
        });
        if let Some(id) = id {
            return id;
        }
        tokio::task::yield_now().await;
    }
}

fn counts(document: &Value) -> Vec<(u64, u64)> {
    document["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row["upload_bytes"].as_str().unwrap().parse().unwrap(),
                row["download_bytes"].as_str().unwrap().parse().unwrap(),
            )
        })
        .collect()
}

#[tokio::test]
async fn kernel_tcp_selects_after_sniff_without_reinterpreting_a_group_slot() -> anyhow::Result<()>
{
    use honk_config::config::{BLOCK_NODE_ID as BLOCK, DIRECT_NODE_ID as DIRECT};
    const PREFIX: &[u8] = b"GET / HTTP/1.0\r\nHost: coherent.test\r\n\r\n";
    for case in ["allow", "deny", "full", "reorder", "removed", "reroute"] {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let dst = listener.local_addr()?;
        let mut client = TcpStream::connect(dst).await?;
        let (accepted, src) = listener.accept().await?;
        let mut config = Config::default();
        config.ensure_builtin_nodes();
        config.global.nfqueue_enable = false;
        config.global.dial_mode = if case == "reroute" {
            "domain++"
        } else {
            "domain+"
        }
        .into();
        config.routing.default_outbound = "captured".into();
        let slotted = matches!(case, "reorder" | "removed" | "reroute");
        config.groups.push(Group {
            name: "captured".into(),
            nodes: vec![if matches!(case, "allow" | "full") {
                BLOCK
            } else {
                DIRECT
            }],
            ..Default::default()
        });
        config.groups.push(Group {
            name: "other".into(),
            nodes: vec![BLOCK],
            ..Default::default()
        });
        let backend = crate::ebpf::mock::MockEbpfBackend::new();
        if slotted {
            let key = build_tuples_key(dst.ip(), dst.port(), src.ip(), src.port(), 6);
            backend.routing_handoffs.lock().insert(
                bytes_of(&key).try_into().unwrap(),
                RoutingHandoffEntry {
                    result: RoutingResult {
                        outbound: OutboundIndex::UserBase as u8,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            );
        }
        let mut cp = ControlPlane::new_with_dns(
            config.clone(),
            Box::new(backend),
            Router::from_config(&config.routing)?,
            Arc::new(ProxyRegistry::default_resolver()?),
            test_dns_forwarder(),
        )?;
        let native = crate::observe::test_support::attach(&mut cp).await;
        native.flows.set_recording(true);
        let handle = cp.spawn_handle();
        let retirement = TestRetirement::start(&handle);
        store_active_tcp_flow(&handle, dst, src).await?;
        let mut serve = Box::pin(handle.serve_connection(accepted, src));
        assert!(futures::poll!(&mut serve).is_pending());
        match case {
            "reorder" => config.groups.swap(0, 1),
            "removed" | "reroute" => {
                config.groups.remove(0);
                config.routing.default_outbound = "direct".into();
            }
            "deny" => config.groups[0].nodes = vec![BLOCK],
            _ => config.groups[0].nodes = vec![DIRECT],
        }
        if case == "full" || case == "reroute" {
            assert!(cp.reload_runtime_config(config, Default::default()).await);
        } else {
            cp.reload_group_manager(&cp.published().load().config, Arc::new(config))
                .await?;
        }
        client.write_all(PREFIX).await?;
        client.shutdown().await?;
        let exchange = async {
            if matches!(case, "deny" | "removed") {
                let result = tokio::select! {
                    r = serve => r,
                    _ = listener.accept() => panic!("retired or blocked decision connected: {case}"),
                };
                if case == "removed" {
                    assert!(
                        result
                            .unwrap_err()
                            .to_string()
                            .contains("handoff group retired")
                    );
                } else {
                    result?;
                    let filter = crate::observe::flows::read::Filters::new(
                        "tcp".into(),
                        "blocked".into(),
                        None,
                        false,
                        1,
                    );
                    let page = native.flows.test_page(filter, None);
                    assert_eq!(page["flows"].as_array().unwrap().len(), 1);
                }
            } else {
                let mut peer = tokio::select! {
                    r = serve.as_mut() => panic!("{case}: expected live post-sniff selection, got {r:?}"),
                    result = listener.accept() => result?.0,
                };
                let exchange = async {
                    let mut prefix = Vec::new();
                    peer.read_to_end(&mut prefix).await?;
                    assert_eq!(prefix, PREFIX, "{case}: replayed or lost sniff prefix");
                    peer.shutdown().await?;
                    Ok::<_, anyhow::Error>(())
                };
                tokio::try_join!(serve, exchange)?;
            }
            Ok::<_, anyhow::Error>(())
        };
        tokio::time::timeout(Duration::from_secs(5), exchange).await??;
        retirement.join(&handle).await?;
    }
    Ok(())
}

#[tokio::test]
async fn rule_bytes_count_final_sniffed_route_once_across_close_and_reload() -> anyhow::Result<()> {
    let scenario = async {
        let api = TcpListener::bind("127.0.0.1:0").await?;
        let listen = api.local_addr()?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let dst = listener.local_addr()?;
        let kernel_client = TcpStream::connect(dst).await?;
        let (kernel_socket, kernel_src) = listener.accept().await?;
        let matched_udp = UdpSocket::bind("127.0.0.1:0").await?;
        let fallback_udp = UdpSocket::bind("127.0.0.1:0").await?;
        let mut config = honk_config::parser::parse_dae_config(&format!(
            "routing {{
                domain(full:meter.test) -> direct
                l4proto(tcp) -> direct
                dport({}) -> direct
                fallback: direct
            }}",
            matched_udp.local_addr()?.port()
        ))?;
        config.global.nfqueue_enable = false;
        config.global.store_subscribe = false;
        config.global.dial_mode = "domain++".into();
        config.experimental.native_api.enabled = true;
        config.experimental.native_api.listen = listen.to_string();
        config.experimental.native_api.allow_anonymous_loopback = true;
        config.ensure_builtin_nodes();
        let fixed = udp_test_node();
        config.groups.push(Group {
            name: "fixed-dns".into(),
            nodes: vec![fixed.id],
            ..Default::default()
        });
        config.nodes.push(fixed);
        let mut registry = ProxyRegistry::new();
        let direct = Arc::new(DirectHandler::new());
        registry
            .register(ProtocolEntry::new(NodeProtocol::Direct, direct.clone()).with_packet(direct));
        let dns = Arc::new(UdpTestHandler {
            mode: UdpTestMode::DnsResponse {
                dials: Default::default(),
            },
        });
        registry.register(ProtocolEntry::new(NodeProtocol::Socks5, dns.clone()).with_packet(dns));
        let backend = crate::ebpf::mock::MockEbpfBackend::new();
        let key = build_tuples_key(dst.ip(), dst.port(), kernel_src.ip(), kernel_src.port(), 6);
        backend.routing_handoffs.lock().insert(
            bytes_of(&key).try_into().unwrap(),
            RoutingHandoffEntry {
                result: RoutingResult {
                    outbound: OutboundIndex::Direct as u8,
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        let router = Router::from_config(&config.routing)?;
        let mut plane = ControlPlane::new_with_dns(
            config,
            Box::new(backend),
            router,
            Arc::new(registry),
            test_dns_forwarder(),
        )?;
        plane.udp_pool = Arc::new(UdpEndpointPool::with_reply_socket_factory(
            8,
            Arc::new(UdpTestReplySocketFactory),
        ));
        let state = Arc::new(
            NativeState::new(&mut plane, listen, SystemTime::now(), Instant::now()).await?,
        );
        state.observation.attach_for_test();
        let embedded = state.enable_connection_tracking();
        let server = NativeServer::start(api, state.clone());
        let http = reqwest::Client::builder().no_proxy().build()?;
        let rules = async || -> anyhow::Result<Value> {
            Ok(http
                .get(format!("http://{listen}/api/v1/rules"))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?)
        };
        let handle = plane.spawn_handle();
        let tracker = &handle.connection_tracker;
        let retirement = TestRetirement::start(&handle);
        let first = rules().await?;
        assert_eq!(counts(&first), [(0, 0); 4]);

        // Clash requests a display match even though the accepted kernel handoff is final.
        assert!(tracker.needs_rule_details());
        let (kernel_client, kernel_up, kernel_task) = tcp_exchange(
            &handle,
            &listener,
            kernel_client,
            kernel_socket,
            kernel_src,
            b"kernel",
        )
        .await?;
        wait_bytes(tracker, kernel_src, (6, 5)).await;
        assert_eq!(
            counts(&rules().await?),
            [(0, 0); 4],
            "kernel display match must not receive relay bytes"
        );
        drop((kernel_client, kernel_up));
        kernel_task.await??;
        tracker.disable_api();

        let source = TcpStream::connect(dst).await?;
        let (accepted, src) = listener.accept().await?;
        let request = b"GET / HTTP/1.1\r\nHost: meter.test\r\n\r\n";
        let (mut client, mut upstream, tcp_task) =
            tcp_exchange(&handle, &listener, source, accepted, src, request).await?;
        wait_bytes(tracker, src, (request.len() as u64, 5)).await;
        use crate::control::quic::test_utils::{
            build_client_hello, protect_initial_packet, wrap_crypto_frame,
        };
        let hello = build_client_hello(Some("meter.test"));
        let packet =
            protect_initial_packet(b"dcid1234", b"", 1, 0, 1, &wrap_crypto_frame(0, &hello));
        let sniffed = udp_exchange(&handle, &matched_udp, &packet, Some(2)).await?;
        let sniffed_id = wait_bytes(tracker, sniffed.local_addr()?, (packet.len() as u64, 3)).await;
        state.observation.core.flows.set_recording(false);
        let plain = udp_exchange(&handle, &matched_udp, b"port", None).await?;
        let fallback = udp_exchange(&handle, &fallback_udp, b"fallback", None).await?;
        wait_bytes(tracker, plain.local_addr()?, (4, 3)).await;
        wait_bytes(tracker, fallback.local_addr()?, (8, 3)).await;
        let fixed = crate::control::connection::handoff::HandoffResult::from(RoutingHandoffEntry {
            routing_generation: handle.ebpf.read().await.routing_policy_generation(),
            result: RoutingResult {
                outbound: OutboundIndex::Direct as u8,
                must: 1,
                ..Default::default()
            },
            ..Default::default()
        });
        let fixed = handle.pin_tcp_dns_route(&fixed, false).await?;
        assert_eq!(
            fixed.decision.rule_traffic(fixed.published.generation),
            None
        );
        let dns_client = UdpSocket::bind("127.0.0.1:0").await?;
        fixed_dns_exchange(&handle, &dns_client, None).await?;
        let expected = [
            ((request.len() + packet.len()) as u64, 8),
            (0, 0),
            (4, 3),
            (8, 3),
        ];
        assert_eq!(
            counts(&rules().await?),
            expected,
            "only the final user rule or real fallback owns bytes"
        );
        handle.udp_pool.remove(
            ScopeId::HOST,
            sniffed.local_addr()?,
            matched_udp.local_addr()?,
        );
        assert!(handle.udp_pool.wait_for_retirements().await);
        assert!(
            !tracker
                .snapshot()
                .iter()
                .any(|e| e.id == sniffed_id.to_string())
        );
        assert_eq!(
            counts(&rules().await?),
            expected,
            "closing the sniffed UDP flow must preserve its bytes exactly once"
        );
        tracker.remove(&sniffed_id);
        assert_eq!(counts(&rules().await?), expected);

        let mut next = (*handle.published.load().config.clone()).clone();
        let rule = &mut next.routing.rules[0];
        rule.condition = honk_config::routing::RoutingCondition {
            port: vec!["53".into()],
            ..Default::default()
        };
        rule.outbound = honk_config::routing::RoutingOutbound::Simple("fixed-dns".into());
        rule.must = true;
        assert!(plane.reload_runtime_config(next, Default::default()).await);
        let reloaded = rules().await?;
        assert_ne!(reloaded["generation_id"], first["generation_id"]);
        assert_eq!(counts(&reloaded), [(0, 0); 4]);
        client.write_all(b"old").await?;
        let mut tail = [0; 3];
        upstream.read_exact(&mut tail).await?;
        assert_eq!(&tail, b"old");
        drop((client, upstream));
        tcp_task.await??;
        assert_eq!(counts(&rules().await?), [(0, 0); 4]);

        let packet_dns = UdpSocket::bind("127.0.0.1:0").await?;
        let dns_bytes = fixed_dns_exchange(&handle, &packet_dns, Some(0)).await?;
        assert_eq!(counts(&rules().await?), [dns_bytes, (0, 0), (0, 0), (0, 0)]);
        let fresh = udp_exchange(&handle, &fallback_udp, b"new", None).await?;
        let id = wait_bytes(tracker, fresh.local_addr()?, (3, 3)).await;
        server.shutdown().await;
        assert!(tracker.native_enabled());
        assert!(
            tracker
                .snapshot()
                .iter()
                .any(|row| row.id == id.to_string())
        );
        assert!(matches!(
            handle.udp_pool.reserve_or_enqueue(
                ScopeId::HOST,
                fresh.local_addr()?,
                fallback_udp.local_addr()?,
                b"again",
                Arc::new(tokio::sync::Semaphore::new(1)).try_acquire_owned()?,
                &handle.stats
            ),
            EndpointReservation::Enqueued
        ));
        let mut bytes = [0; 7];
        let (len, peer) = fallback_udp.recv_from(&mut bytes).await?;
        assert_eq!(&bytes[..len], b"again");
        fallback_udp.send_to(b"another", peer).await?;
        assert_eq!(fresh.recv(&mut bytes).await?, 7);
        assert_eq!(&bytes, b"another");
        assert_eq!(wait_bytes(tracker, fresh.local_addr()?, (8, 10)).await, id);
        let generation = handle.published.load().generation;
        let expected = [dns_bytes, (0, 0), (0, 0), (8, 10)];
        let snapshot = || {
            tracker
                .rule_traffic_snapshot(generation, 4, Instant::now() + Duration::from_secs(5))
                .unwrap()
        };
        assert_eq!(snapshot(), expected);
        drop(embedded);
        assert!(!tracker.is_enabled());
        assert!(tracker.snapshot().is_empty());
        retirement.join(&handle).await?;
        assert_eq!(snapshot(), expected);
        Ok(())
    };
    tokio::time::timeout(Duration::from_secs(15), scenario).await?
}
