use super::*;

/// The node's own download view is TLS-only; tests substitute a cleartext download node.
fn split(
    upload: &Peer,
    download: &Peer,
    mode: XhttpMode,
) -> (EphemeralRuntimeGuard, Arc<XhttpRuntime>) {
    let endpoint = |peer: &Peer| {
        let mut node = node(mode, 32);
        node.address = peer.address.ip().to_string();
        node.port = peer.address.port();
        node
    };
    let mut upload_node = endpoint(upload);
    upload_node.normalize_stream_transport().unwrap();
    upload_node.id = upload_node.derive_id();
    let mut download_node = endpoint(download);
    let options = download_node
        .transport_mut()
        .unwrap()
        .xhttp
        .as_mut()
        .unwrap();
    options.host = Some("download.example".into());
    options.path = "/down/".into();
    download_node.normalize_stream_transport().unwrap();
    let transport = XhttpRuntime::with_download(&upload_node, Some(download_node));
    (
        EphemeralRuntimeGuard::with_xhttp(&upload_node, transport.clone()),
        transport,
    )
}

#[test]
fn download_settings_give_the_node_runtime_a_download_pool() {
    let mut node = node(XhttpMode::PacketUp, 32);
    assert_eq!(XhttpRuntime::new(&node).unwrap().pools().count(), 1);
    node.transport_mut()
        .unwrap()
        .xhttp
        .as_mut()
        .unwrap()
        .download = Some(Box::new(honk_config::node::XhttpDownload {
        address: "down.example".into(),
        port: 443,
        server_name: None,
        host: None,
        path: "/down/".into(),
        x_padding_bytes: XhttpRange {
            min: 100,
            max: 1000,
        },
    }));
    assert_eq!(XhttpRuntime::new(&node).unwrap().pools().count(), 2);
}

#[tokio::test]
async fn warm_retire_and_shutdown_reach_the_download_peer() {
    tokio::time::timeout(DEADLINE, async {
        let upload_peer = Peer::new(32).await;
        let download_peer = Peer::new(32).await;
        for retire in [false, true] {
            let (owner, transport) = split(&upload_peer, &download_peer, XhttpMode::PacketUp);
            let runtime = owner.runtime();
            let (warm, events) = crate::proxy::request_observation_support::observed();
            warm.scope(XhttpRuntime::warm(&runtime, DEADLINE))
                .await
                .unwrap();
            assert!(events.lock().is_empty());
            for pool in transport.pools() {
                assert_eq!(pool.live_session_count(), 1);
                assert!(pool.has_usable_session());
            }
            if retire {
                transport.retire();
            } else {
                drop(owner);
            }
            for pool in transport.pools() {
                assert!(pool.is_retired(), "retire={retire}");
            }
        }
    })
    .await
    .expect("split-peer warm stalled");
}

#[tokio::test]
async fn reused_upload_attaches_its_actual_peer_only_on_commit() {
    use crate::proxy::request_observation_support::{milestones, observed};
    use crate::runtime::flow_observation::{FlowEvent, Milestone, ResolutionLocation};
    let attached = |events: &[FlowEvent]| {
        events
            .iter()
            .filter_map(|e| match e {
                FlowEvent::TransportAttached {
                    server_addr,
                    resolution_location,
                } => Some((*server_addr, *resolution_location)),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    tokio::time::timeout(DEADLINE, async {
        let mut up = Peer::new(64).await;
        let mut down = Peer::new(64).await;
        let (owner, transport) = split(&up, &down, XhttpMode::StreamUp);
        let runtime = owner.runtime();
        let (cold, cold_events) = observed();
        let stream = cold
            .scope(transport.open(&runtime, None, DEADLINE))
            .await
            .unwrap();
        let (get, post) = (down.next().await, up.next().await);
        assert_eq!(
            (get.request.method(), post.request.method()),
            (&http::Method::GET, &http::Method::POST)
        );
        let unknown = ResolutionLocation::Unknown;
        assert_eq!(
            attached(&cold_events.lock()),
            [(Some(down.address), unknown), (Some(up.address), unknown)]
        );
        assert_eq!(
            milestones(&cold_events.lock(), Milestone::TransportReady),
            1
        );
        drop(stream);
        for winner in [false, true] {
            // Stream drop aborts the upload task; its H2 permit is released when that task exits.
            wait_released(&runtime).await;
            let (observer, events) = observed();
            let (_stream, prepared) = observer
                .scope(transport.prepare(&runtime, None, DEADLINE))
                .await
                .unwrap();
            assert_eq!(down.next().await.carrier, get.carrier);
            assert_eq!(up.next().await.carrier, post.carrier);
            assert!(attached(&events.lock()).is_empty());
            if winner {
                prepared.commit().unwrap();
            } else {
                drop(prepared);
            }
            let expected = winner.then_some((Some(up.address), unknown));
            assert_eq!(attached(&events.lock()), expected.as_slice());
            assert_eq!(milestones(&events.lock(), Milestone::TransportReady), 0);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn get_reaches_only_the_download_peer_and_supplied_socket_stays_upload() {
    for mode in [XhttpMode::PacketUp, XhttpMode::StreamUp] {
        tokio::time::timeout(DEADLINE, async {
            let mut upload_peer = Peer::new(32).await;
            let mut download_peer = Peer::new(32).await;
            let (owner, transport) = split(&upload_peer, &download_peer, mode);
            let runtime = owner.runtime();
            let supplied = TcpStream::connect(upload_peer.address).await.unwrap();
            let (mut stream, preparation) = transport
                .prepare(&runtime, Some(supplied), DEADLINE)
                .await
                .unwrap();
            let mut get = download_peer.next().await;
            assert_eq!(get.request.method(), http::Method::GET);
            assert_eq!(
                get.request.uri().authority().unwrap().as_str(),
                "download.example"
            );
            let session = get
                .request
                .uri()
                .path()
                .strip_prefix("/down/")
                .unwrap()
                .to_owned();
            uuid::Uuid::parse_str(&session).unwrap();

            stream.write_all(b"up").await.unwrap();
            stream.flush().await.unwrap();
            let mut post = upload_peer.next().await;
            assert_eq!(post.request.method(), http::Method::POST);
            let expected = match mode {
                XhttpMode::PacketUp => format!("{WIRE_PREFIX}{session}/0"),
                _ => format!("{WIRE_PREFIX}{session}"),
            };
            assert_eq!(post.request.uri().path(), expected);
            assert_eq!(receive(post.request.body_mut(), 2).await, b"up");
            response(&mut post.respond, 200, false);
            let mut reply = response(&mut get.respond, 200, false);
            send(&mut reply, Bytes::from_static(b"down"), false).await;
            let mut received = [0; 4];
            stream.read_exact(&mut received).await.unwrap();
            assert_eq!(&received, b"down");

            preparation.commit().unwrap();
            assert_eq!(transport.upload.pool.live_session_count(), 1);
            assert_eq!(
                transport
                    .pools()
                    .map(|pool| pool.live_session_count())
                    .sum::<usize>(),
                2
            );
            drop(stream);
        })
        .await
        .unwrap_or_else(|_| panic!("split {mode:?} exchange stalled"));
    }
}

#[tokio::test]
async fn dead_download_carrier_fails_commit_without_publishing_either_peer() {
    tokio::time::timeout(DEADLINE, async {
        let upload_peer = Peer::new(32).await;
        let mut download_peer = Peer::new(32).await;
        let (owner, transport) = split(&upload_peer, &download_peer, XhttpMode::StreamUp);
        let runtime = owner.runtime();
        let (mut stream, preparation) = transport.prepare(&runtime, None, DEADLINE).await.unwrap();
        download_peer.next().await;
        drop(download_peer);
        assert!(stream.read(&mut [0; 1]).await.is_err());
        assert!(preparation.commit().is_err());
        drop(stream);
        for pool in transport.pools() {
            assert_eq!(pool.live_session_count(), 0);
        }
    })
    .await
    .expect("dead download carrier stalled the preparation");
}

#[tokio::test]
async fn dead_upload_carrier_fails_commit_without_publishing_either_peer() {
    tokio::time::timeout(DEADLINE, async {
        let mut upload_peer = Peer::new(32).await;
        let mut download_peer = Peer::new(32).await;
        let (owner, transport) = split(&upload_peer, &download_peer, XhttpMode::StreamUp);
        let runtime = owner.runtime();
        let (mut stream, preparation) = transport.prepare(&runtime, None, DEADLINE).await.unwrap();
        let _get = download_peer.next().await;
        upload_peer.next().await;
        drop(upload_peer);
        assert!(stream.read(&mut [0; 1]).await.is_err());
        assert!(preparation.commit().is_err());
        drop(stream);
        for pool in transport.pools() {
            assert_eq!(pool.live_session_count(), 0);
        }
    })
    .await
    .expect("dead upload carrier stalled the preparation");
}

#[tokio::test]
async fn split_get_waits_for_explicit_ech_admission_on_the_upload() {
    if crate::bootstrap::run_global_test_in_child(
        "proxy::transport::xhttp::tests::download::split_get_waits_for_explicit_ech_admission_on_the_upload",
    ) {
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut upload = node(XhttpMode::PacketUp, 32);
    upload.address = "127.0.0.1".into();
    upload.port = listener.local_addr().unwrap().port();
    let tls = upload.tls_mut().unwrap();
    tls.enabled = true;
    tls.ech_enabled = true;
    tls.ech_query_server_name = Some("owner.test".into());
    upload.normalize_stream_transport().unwrap();
    upload.id = upload.derive_id();
    let mut download = upload.clone();
    download.tls_mut().unwrap().ech_query_server_name = None;
    download.tls_mut().unwrap().ech_enabled = false;
    let transport = XhttpRuntime::with_download(&upload, Some(download));
    let owner = EphemeralRuntimeGuard::with_xhttp(&upload, transport.clone());
    struct NoLeaf;
    impl crate::bootstrap::EchResolver for NoLeaf {
        fn required(&self) -> std::io::Result<bool> {
            Ok(false)
        }
        fn lookup(&self, _: &str) -> std::io::Result<Option<crate::bootstrap::EchLookup>> {
            panic!("split admission must not start an ECH lookup")
        }
    }
    crate::bootstrap::set_ech_resolver(Some(Arc::new(NoLeaf)));
    let warm = tokio::time::timeout(DEADLINE, XhttpRuntime::warm(&owner.runtime(), DEADLINE))
        .await
        .unwrap()
        .unwrap_err();
    crate::test_support::assert_ech_capability_refusal(&warm);
    assert!(transport.pools().all(|pool| pool.live_session_count() == 0));
    let error = transport
        .open(&owner.runtime(), None, Duration::from_millis(100))
        .await
        .unwrap_err();
    crate::test_support::assert_ech_capability_refusal(&error);
    assert!(
        tokio::time::timeout(Duration::from_millis(20), listener.accept())
            .await
            .is_err()
    );
}
