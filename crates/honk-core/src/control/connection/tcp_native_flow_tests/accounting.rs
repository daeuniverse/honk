use crate::control::tests::{
    store_active_tcp_flow,
    support::{self, control_plane, serve_test_udp_to, udp_test_forwarder},
};
use crate::control::uid::tests::gated_resolver;
use crate::control::*;
use honk_config::node::Group;
use serde_json::Value;
use std::time::{Instant, SystemTime};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

#[tokio::test]
async fn native_tcp_accounting_updates_before_close() -> anyhow::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let destination = listener.local_addr()?;
    let mut client = TcpStream::connect(destination).await?;
    let (accepted, peer) = listener.accept().await?;
    let mut config = Config::default();
    config.ensure_builtin_nodes();
    config.global.dial_mode = "ip".into();
    config.routing.default_outbound = "G".into();
    config.groups.push(Group {
        name: "G".into(),
        nodes: config.nodes.iter().map(|node| node.id).collect(),
        ..Default::default()
    });
    {
        config.experimental.native_api.enabled = true;
        config.experimental.native_api.allow_anonymous_loopback = true;
    }
    let router = Router::new(&config.routing.rules, &config.routing.default_outbound)?;
    let plane = ControlPlane::new(
        config,
        Box::new(crate::ebpf::mock::MockEbpfBackend::new()),
        router,
        Arc::new(ProxyRegistry::default_resolver()?),
        DnsResolver::new(&honk_config::dns::DnsConfig::default())?,
        udp_test_forwarder(),
    )?;
    plane
        .published()
        .load()
        .group_manager
        .set_selector_choice("G", "direct", honk_outbound::group::SelectorNetworks::Both)
        .unwrap();
    let mut plane = plane;
    let (native, api_url, http) = {
        plane.udp_pool = Arc::new(UdpEndpointPool::with_reply_socket_factory(
            4,
            Arc::new(support::UdpTestReplySocketFactory),
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let state = crate::native_api::NativeState::new(
            &mut plane,
            address,
            std::time::SystemTime::now(),
            std::time::Instant::now(),
        )
        .await?;
        let server = crate::native_api::NativeServer::start(listener, Arc::new(state));
        let url = format!("http://{address}/api/v1/runtime");
        let http = reqwest::Client::builder().no_proxy().build()?;
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let body: serde_json::Value =
                    http.get(&url).send().await.unwrap().json().await.unwrap();
                if body["traffic"]["sampled_at"].is_string() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await?;
        (server, url, http)
    };
    let handle = plane.spawn_handle();
    let retirement = support::TestRetirement::start(&handle);
    handle.connection_tracker.disable_api();
    store_active_tcp_flow(&handle, destination, peer).await?;
    let worker = handle.clone();
    let task = tokio::spawn(async move { worker.serve_connection(accepted, peer).await });
    let (mut upstream, _) =
        tokio::time::timeout(Duration::from_secs(5), listener.accept()).await??;

    client.write_all(b"upload").await?;
    let mut received = [0; 6];
    upstream.read_exact(&mut received).await?;
    assert_eq!(&received, b"upload");
    upstream.write_all(b"download").await?;
    let mut received = [0; 8];
    client.read_exact(&mut received).await?;
    assert_eq!(&received, b"download");
    assert!(!task.is_finished());
    let totals = handle.stats.snapshot();
    assert_eq!((totals["G"].tx_bytes, totals["G"].rx_bytes), (6, 8));
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let body: serde_json::Value = http
                .get(&api_url)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            if body["traffic"]["rates"]["upload_bytes_per_second"]
                .as_str()
                .is_some_and(|rate| rate.parse::<u64>().unwrap() > 0)
            {
                assert_eq!(body["traffic"]["bytes"]["upload"], "6");
                assert_eq!(body["traffic"]["bytes"]["download"], "8");
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    {
        let url = api_url.replace("runtime", "connections");
        let before: serde_json::Value = http.get(&url).send().await?.json().await?;
        assert_eq!(before["tcp"][0]["outbound"], "G");
        handle
            .published
            .load()
            .group_manager
            .set_selector_choice("G", "block", honk_outbound::group::SelectorNetworks::Both)
            .unwrap();
        let after: serde_json::Value = http.get(&url).send().await?.json().await?;
        assert_eq!(after["tcp"][0]["id"], before["tcp"][0]["id"]);
        assert_eq!(after["tcp"][0]["outbound"], "G");
    }

    client.shutdown().await?;
    upstream.shutdown().await?;
    drop(client);
    drop(upstream);
    tokio::time::timeout(Duration::from_secs(5), task).await???;
    let totals = handle.stats.snapshot();
    assert_eq!((totals["G"].tx_bytes, totals["G"].rx_bytes), (6, 8));
    {
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let body: serde_json::Value = http.get(&api_url).send().await?.json().await?;
        assert_eq!(body["traffic"]["rates"]["upload_bytes_per_second"], "0");
        assert_eq!(body["traffic"]["rates"]["download_bytes_per_second"], "0");
        assert_eq!(body["traffic"]["bytes"]["upload"], "6");
        handle
            .published
            .load()
            .group_manager
            .set_selector_choice("G", "direct", honk_outbound::group::SelectorNetworks::Both)
            .unwrap();
        let echo = UdpSocket::bind("127.0.0.1:0").await?;
        let udp_client = UdpSocket::bind("127.0.0.1:0").await?;
        let source = udp_client.local_addr()?;
        let target = echo.local_addr()?;
        serve_test_udp_to(&handle, source, target, b"packet").await?;
        let mut packet = [0; 16];
        let (size, sender) =
            tokio::time::timeout(Duration::from_secs(3), echo.recv_from(&mut packet)).await??;
        assert_eq!(&packet[..size], b"packet");
        echo.send_to(&packet[..size], sender).await?;
        let (size, _) =
            tokio::time::timeout(Duration::from_secs(3), udp_client.recv_from(&mut packet))
                .await??;
        assert_eq!(&packet[..size], b"packet");
        let body: serde_json::Value = http
            .get(api_url.replace("runtime", "connections?type=udp"))
            .send()
            .await?
            .json()
            .await?;
        assert_eq!(body["udp"][0]["outbound"], "G");
        assert_eq!(body["udp"][0]["upload_bytes"], "6");
        assert_eq!(body["udp"][0]["download_bytes"], "6");
        let totals = handle.stats.snapshot();
        assert_eq!((totals["G"].tx_bytes, totals["G"].rx_bytes), (12, 14));
        handle
            .udp_pool
            .remove(honk_datapath::ScopeId::HOST, source, target);
        native.shutdown().await;
    }
    retirement.join(&handle).await?;
    Ok(())
}

#[tokio::test]
async fn uid_enrichment_updates_matching_tcp_udp_flow_without_blocking_admission()
-> anyhow::Result<()> {
    use crate::control::{
        EndpointReservation, UdpEndpointPool,
        tests::{
            store_active_tcp_flow,
            support::{TestRetirement, UdpTestReplySocketFactory},
        },
    };
    use crate::native_api::{NativeServer, NativeState};
    use serde_json::json;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream, UdpSocket},
    };
    timeout(Duration::from_secs(15), async {
        for enabled in [false, true] {
            let api = TcpListener::bind("127.0.0.1:0").await?;
            let listen = api.local_addr()?;
            let mut config = honk_config::Config::default();
            config.ensure_builtin_nodes();
            config.global.nfqueue_enable = false;
            config.global.store_subscribe = false;
            config.global.dial_mode = "ip".into();
            config.experimental.native_api.enabled = true;
            config.experimental.native_api.listen = listen.to_string();
            config.experimental.native_api.allow_anonymous_loopback = true;
            let mut plane = control_plane(config);
            plane.udp_pool = Arc::new(UdpEndpointPool::with_reply_socket_factory(
                2,
                Arc::new(UdpTestReplySocketFactory),
            ));
            assert!(plane.uid_worker.is_none());
            let (resolver, mut calls) = gated_resolver();
            plane.set_uid_resolver(enabled.then_some(resolver));
            let state =
                NativeState::new(&mut plane, listen, SystemTime::now(), Instant::now()).await?;
            state.observation.attach_for_test();
            let server = NativeServer::start(api, Arc::new(state));
            let http = reqwest::Client::builder().no_proxy().build()?;
            let get = async |path: &str| -> anyhow::Result<Value> {
                Ok(http
                    .get(format!("http://{listen}/api/v1/{path}"))
                    .send()
                    .await?
                    .error_for_status()?
                    .json()
                    .await?)
            };
            let handle = plane.spawn_handle();
            assert_eq!(handle.uid.is_some(), enabled);
            let retirement = TestRetirement::start(&handle);
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let tcp_dst = listener.local_addr()?;
            let mut client = TcpStream::connect(tcp_dst).await?;
            let (accepted, tcp_src) = listener.accept().await?;
            store_active_tcp_flow(&handle, tcp_dst, tcp_src).await?;
            let tcp = handle.clone();
            let relay = tokio::spawn(async move { tcp.serve_connection(accepted, tcp_src).await });
            let (mut upstream, _) = listener.accept().await?;
            let held = if enabled {
                let (proto, src, dst, reply) = calls.recv().await.unwrap();
                assert_eq!((proto, src, dst), (6, tcp_src, tcp_dst));
                Some(reply)
            } else {
                None
            };
            client.write_all(b"t").await?;
            assert_eq!(upstream.read_u8().await?, b't');

            let client_udp = UdpSocket::bind("127.0.0.1:0").await?;
            let upstream_udp = UdpSocket::bind("127.0.0.1:0").await?;
            let (udp_src, udp_dst) = (client_udp.local_addr()?, upstream_udp.local_addr()?);
            let EndpointReservation::Initializing(lease) = handle.udp_pool.reserve_or_enqueue(
                honk_datapath::ScopeId::HOST,
                udp_src,
                udp_dst,
                b"u",
                Arc::new(tokio::sync::Semaphore::new(1)).try_acquire_owned()?,
                &handle.stats,
            ) else {
                panic!("new UDP tuple must initialize");
            };
            handle.serve_udp_connection(lease).await?;
            let mut bytes = [0];
            assert_eq!(upstream_udp.recv(&mut bytes).await?, 1);
            assert_eq!(bytes, *b"u");

            let initial = get("connections?detail=full").await?;
            let [tcp_flow, udp_flow] = ["tcp", "udp"].map(|network| {
                let entry = &initial[network][0];
                assert_eq!(entry.get("owner_uid"), Some(&Value::Null));
                entry["flow_id"].as_str().unwrap()
            });
            let paths = [tcp_flow, udp_flow].map(|id| format!("flows/{id}"));
            for path in &paths {
                assert_eq!(get(path).await?["input"].get("uid"), Some(&Value::Null));
            }
            if let Some(reply) = held {
                reply.send(Some(0)).unwrap();
                let (proto, src, dst, reply) = calls.recv().await.unwrap();
                assert_eq!((proto, src, dst), (17, udp_src, udp_dst));
                reply.send(Some(u32::MAX - 1)).unwrap();
                while get(&paths[1]).await?["input"]["uid"].is_null() {
                    tokio::task::yield_now().await;
                }
            }
            let connections = get("connections").await?;
            let flows = get("flows?detail=full").await?;
            for (network, flow_id, path, uid) in [
                ("tcp", tcp_flow, &paths[0], 0),
                ("udp", udp_flow, &paths[1], u32::MAX - 1),
            ] {
                let expected = json!(enabled.then_some(uid));
                assert_eq!(connections[network][0]["owner_uid"], expected);
                assert_eq!(get(path).await?["input"]["uid"], expected);
                let row = flows["flows"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|row| row["id"] == flow_id)
                    .unwrap();
                assert_eq!(row["input"]["uid"], expected);
            }
            client.shutdown().await?;
            upstream.shutdown().await?;
            relay.await??;
            retirement.join(&handle).await?;
            server.shutdown().await;
            plane.finalize_userspace_shutdown().await?;
            assert!(plane.uid_worker.is_none() && calls.recv().await.is_none());
        }
        Ok(())
    })
    .await?
}
