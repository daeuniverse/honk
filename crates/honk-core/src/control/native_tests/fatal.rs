use crate::control::{
    ControlCommand, EnginePhase,
    client::SelectionRequest,
    packet_endpoint::{
        PacketEndpoints,
        tests::{
            admit_established_tcp, established_tcp, scope,
            startup::{fatal::reload, xdp_plane_with},
        },
    },
};
use crate::subscription::{AuthorizedSubscription, SubscriptionSupervisor};
use honk_netstack::MemoryBudget;
use std::{
    io,
    sync::Arc,
    task::Poll,
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn fatal_selector_releases_real_config_and_subscription_shutdown_before_cq() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let budget = MemoryBudget::new(64 << 20);
        let (scope, scope_owner) = scope(&budget);
        let (mut plane, _health) = xdp_plane_with("Rule", "block", |config| {
            config.groups[0].interrupt_connections = true;
            config.routing.default_outbound = "packet-control".into();
        }).await;
        let native = crate::native_api::observation::NativeObservation::attach(&mut plane).await;
        let mut phase = plane.observe_phase();
        let commands = plane.command_sender();
        let active_config = Arc::clone(&plane.config);
        let tracker = Arc::clone(&plane.connection_tracker);
        tracker.enable();
        let mut subscriptions = SubscriptionSupervisor::prepare(&mut honk_config::Config::default(), None, Vec::new()).await.unwrap();
        subscriptions.start(commands.clone());
        let subscription_handle = subscriptions.handle();
        let directory = tempfile::tempdir().unwrap();
        let entry = directory.path().join("main.dae");
        std::fs::write(&entry, "global {\n nfqueue_enable: false\n dial_mode: ip\n}\ndatapath {\n backend: xdp\n direct: endpoint\n interface { dut0: lan }\n}\nrouting { fallback: direct }\n").unwrap();
        let service = Arc::clone(&native.configuration);
        service.attach_phase(phase.clone());
        let coordinator = service.start(
            crate::native_api::store::SourceStore::File(entry.into()), None,
            directory.path().to_path_buf(), Arc::clone(&active_config), plane.log_files(),
            plane.startup_downgrades(),
            plane.diagnostics_handle(), commands.clone(), subscription_handle.clone(),
        ).await;
        let (endpoints, mut owner) = PacketEndpoints::new(plane, vec![(scope.clone(), scope_owner)], 4).await.unwrap();
        endpoints.capture_ready().unwrap();
        while *phase.borrow() != EnginePhase::Running { phase.changed().await.unwrap(); }

        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (flow, _) = established_tcp(&scope, upstream.local_addr().unwrap()).await;
        admit_established_tcp(&endpoints, flow).await;
        let (mut server, _) = upstream.accept().await.unwrap();
        server.write_all(b"CQ-held selector reply").await.unwrap();
        let output = loop {
            let output = scope.next_output().await.unwrap();
            if output.packet().ends_with(b"CQ-held selector reply") { break output; }
            output.release();
        };
        assert_eq!(tracker.snapshot().len(), 1);
        let late_permit = commands.clone().reserve_owned().await.unwrap();
        let (result, selector_reply) = tokio::sync::oneshot::channel();
        commands.send(ControlCommand::SetSelector {
            request: SelectionRequest::Name { group: "packet-control".into(), member: "block".into() },
            reply: result,
        }).await.unwrap();
        assert_eq!(server.read(&mut [0; 1]).await.unwrap(), 0, "real selector cancellation closes the upstream before waiting for packet retirement");
        assert_eq!(tracker.snapshot().len(), 1, "CQ output keeps the actual interruption unfinished");
        let mut selector_reply = Box::pin(selector_reply);
        assert!(futures::poll!(&mut selector_reply).is_pending());

        service.request_sighup().unwrap();
        let provider = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        subscription_handle.reconcile(vec![AuthorizedSubscription {
            subscription: honk_config::subscription::Subscription {
                name: "fatal-publication".into(), url: format!("http://{}", provider.local_addr().unwrap()),
                download_detour: "direct".into(), update_interval: 0, ..Default::default()
            }, revision: 1,
        }]).await.unwrap();
        let (mut fetch, _) = provider.accept().await.unwrap();
        let mut headers = Vec::new();
        while !headers.ends_with(b"\r\n\r\n") { headers.push(fetch.read_u8().await.unwrap()); }
        let body = "socks5://127.0.0.1:11088#fatal-publication";
        fetch.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
        drop(fetch);
        while commands.capacity() > commands.max_capacity() - 3 { tokio::task::yield_now().await; }

        let mut warned = false;
        let mut failed = Box::pin(crate::xdp::join_endpoints(&mut owner,
            |_| Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, "invalid CQ").into())),
            Instant::now(), &mut warned));
        assert!(futures::poll!(&mut failed).is_pending());
        commands.closed().await;
        assert!(selector_reply.await.is_err(), "fatal active result is indeterminate, not a fabricated success");
        coordinator.shutdown().await;
        assert_eq!(subscriptions.shutdown().await.unwrap(), 0);
        assert!(futures::poll!(&mut failed).is_pending(), "pre-close permit still owns a possible acknowledgement");
        let (late_command, late_reply) = reload((**active_config.read().await).clone());
        late_permit.send(late_command);
        assert!(late_reply.await.is_err());
        assert!(failed.await.is_err());
        assert!(owner.poll_join_plane(&mut std::task::Context::from_waker(std::task::Waker::noop())).is_pending(), "selector completion remains retained by actual CQ output");
        assert_eq!(tracker.snapshot().len(), 1);
        assert!(output.packet().ends_with(b"CQ-held selector reply"));
        assert!(budget.used() > 0);

        assert!(scope.next_output().await.is_none());
        output.release();
        endpoints.shutdown().await.unwrap();
        owner.run().await.unwrap();
        assert!(tracker.snapshot().is_empty());
    }).await.expect("fatal acknowledgements and actual output release must complete independently");
}
