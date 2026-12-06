use crate::control::{
    DrainTracker, StatsManager,
    dns_listener::{
        BoundDnsListener,
        tests::{
            controller, controller_with_config, query, read_tcp_frame, start_listener,
            stop_listener, udp_exchange,
        },
    },
};
use honk_config::dns::DnsBindEndpoint;
use honk_datapath::ScopeId;
use std::{
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Semaphore,
};

#[tokio::test]
async fn native_log_feed_admits_the_listener_start() {
    use futures::StreamExt;
    if crate::native_api::logs::tests::run_isolated(
        "control::native_tests::dns::native_log_feed_admits_the_listener_start",
    ) {
        return;
    }
    use tracing_subscriber::prelude::*;
    let store = Arc::new(crate::native_api::logs::LogStore::new(
        "listener-start".into(),
        true,
        "info",
    ));
    let (layer, binding) = crate::native_api::logs::tracing_layer();
    let dispatch = tracing::Dispatch::new(tracing_subscriber::registry().with(layer));
    binding.bind(Arc::downgrade(&store));
    let mut stream = store.stream_for_test().into_body().into_data_stream();
    let mut next = async || {
        let frame = tokio::time::timeout(Duration::from_secs(1), stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        String::from_utf8(frame.to_vec()).unwrap()
    };
    assert!(next().await.starts_with("event: stream.ready\n"));
    let (controller, _) = controller([192, 0, 2, 10]);
    let (mut listener, _, drain) = tracing::dispatcher::with_default(&dispatch, || {
        start_listener("udp://127.0.0.1:0", controller)
    });
    let frame = next().await;
    let record: serde_json::Value = serde_json::from_str(
        frame
            .lines()
            .find_map(|line| line.strip_prefix("data: "))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(record["message"], "Standalone DNS listener started");
    assert_eq!(record["fields"]["tcp"], false);
    assert_eq!(record["fields"]["udp"], true);
    stop_listener(&mut listener, &drain).await;
    store.shutdown();
}

#[tokio::test]
async fn native_bound_dns_records_each_udp_query_and_tcp_frame_without_dns_log() {
    let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_addr = api_listener.local_addr().unwrap();
    let mut config = honk_config::Config::default();
    config.global.nfqueue_enable = false;
    config.global.store_subscribe = false;
    config.experimental.native_api.enabled = true;
    config.experimental.native_api.record_dns_log = false;
    config.experimental.native_api.listen = api_addr.to_string();
    config.experimental.native_api.secret = "bound-flow-test".into();
    config.ensure_builtin_nodes();
    let mut plane = crate::control::tests::support::control_plane(config);
    plane.diagnostics.write().generation = 17;
    let state = Arc::new(
        crate::native_api::NativeState::new(
            &mut plane,
            api_addr,
            std::time::SystemTime::now(),
            std::time::Instant::now(),
        )
        .await
        .unwrap(),
    );
    let native = Arc::clone(&state.observation);
    let api_server = crate::native_api::NativeServer::start(api_listener, state);
    native.attach_for_test();
    let (controller, calls) = controller([192, 0, 2, 10]);
    controller
        .dns_service()
        .observer
        .attach(&native.dns.recorder);
    let bound = BoundDnsListener::bind(
        &DnsBindEndpoint::parse("tcp+udp://127.0.0.1:0").unwrap(),
        None,
    )
    .unwrap();
    let address = bound.local_addr();
    let drain = Arc::new(DrainTracker::new());
    let mut listener = bound
        .spawn(
            controller,
            Arc::new(Semaphore::new(16)),
            Arc::new(StatsManager::new()),
            Arc::clone(&drain),
            Some(Arc::clone(&native.core)),
            plane.diagnostics.clone(),
            ScopeId::HOST,
        )
        .unwrap();
    let response = udp_exchange(address, &query("udp.flow.test", 1)).await;
    assert_eq!(response[3] & 15, 0);
    let mut tcp = TcpStream::connect(address).await.unwrap();
    for (domain, txid) in [("first.flow.test", 2), ("second.flow.test", 3)] {
        crate::dns::transport::write_length_prefixed(&mut tcp, &query(domain, txid))
            .await
            .unwrap();
        assert_eq!(read_tcp_frame(&mut tcp).await[3] & 15, 0);
    }
    drop(tcp);
    stop_listener(&mut listener, &drain).await;
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    let (saturated, rejected_calls) =
        controller_with_config([192, 0, 2, 10], &honk_config::dns::DnsConfig::default(), 0);
    saturated
        .dns_service()
        .observer
        .attach(&native.dns.recorder);
    let bound = BoundDnsListener::bind(&DnsBindEndpoint::parse("udp://127.0.0.1:0").unwrap(), None)
        .unwrap();
    let address = bound.local_addr();
    let drain = Arc::new(DrainTracker::new());
    let mut listener = bound
        .spawn(
            saturated,
            Arc::new(Semaphore::new(16)),
            Arc::new(StatsManager::new()),
            Arc::clone(&drain),
            Some(Arc::clone(&native.core)),
            plane.diagnostics.clone(),
            ScopeId::HOST,
        )
        .unwrap();
    let refused = udp_exchange(address, &query("refused.flow.test", 4)).await;
    assert_eq!(refused[3] & 15, 5);
    stop_listener(&mut listener, &drain).await;
    assert_eq!(rejected_calls.load(Ordering::SeqCst), 0);
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let page: serde_json::Value = client
        .get(format!("http://{api_addr}/api/v1/flows"))
        .bearer_auth("bound-flow-test")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let flows = page["flows"].as_array().unwrap();
    assert_eq!(flows.len(), 3);
    let mut rejected = 0;
    for flow in flows {
        let id = flow["id"].as_str().unwrap();
        let detail: serde_json::Value = client
            .get(format!("http://{api_addr}/api/v1/flows/{id}"))
            .bearer_auth("bound-flow-test")
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let steps = detail["trace"]["steps"].as_array().unwrap();
        let delivered: Vec<_> = steps
            .iter()
            .filter(|step| {
                step["stage"] == "dns"
                    && step["data"]["status"] == "delivered"
                    && step["data"]["parent_lookup_id"].is_null()
            })
            .collect();
        assert_eq!(
            delivered.len(),
            if flow["network"] == "tcp" { 2 } else { 1 }
        );
        let ids: std::collections::HashSet<_> = delivered
            .iter()
            .map(|step| step["data"]["lookup_id"].as_str().unwrap())
            .collect();
        assert_eq!(ids.len(), delivered.len());
        rejected += usize::from(steps.iter().any(|step| {
            step["stage"] == "dns"
                && step["data"]["status"] == "rejected"
                && step["data"]["error"] == "admission_refused"
        }));
        assert!(detail["ended_at"].is_string());
        assert!(
            !steps
                .iter()
                .any(|step| step["data"]["milestone"] == "target_confirmed")
        );
    }
    assert_eq!(rejected, 1);
    api_server.shutdown().await;
}
