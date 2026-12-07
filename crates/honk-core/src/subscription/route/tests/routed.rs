use super::super::failure_code;
use super::*;
use crate::subscription::{SubscriptionStore, SubscriptionSupervisor};

#[tokio::test]
async fn the_default_fetch_goes_through_routing() {
    let (address, requests) = server().await;
    let (routing, dials) = routing("proxy");
    let nodes = manager(routing)
        .fetch(&subscription(address, ""))
        .await
        .unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(dials.load(Ordering::SeqCst), 1, "the rules chose the group");
    let requests = requests.lock();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].contains("user-agent: honk/"));
    assert!(requests[0].contains("x-token: abc"));
}

#[tokio::test]
async fn the_routing_rules_can_send_the_fetch_direct() {
    let (address, requests) = server().await;
    let (routing, dials) = routing("direct");
    let nodes = manager(routing)
        .fetch(&subscription(address, "routing"))
        .await
        .unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(dials.load(Ordering::SeqCst), 0);
    assert_eq!(requests.lock().len(), 1);
}

#[tokio::test]
async fn the_direct_override_ignores_the_rules_and_needs_no_routing() {
    let (address, requests) = server().await;
    let (routing, dials) = routing("proxy");
    let nodes = manager(routing)
        .fetch(&subscription(address, "direct"))
        .await
        .unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(dials.load(Ordering::SeqCst), 0);
    let nodes = SubscriptionManager::new()
        .unwrap()
        .fetch(&subscription(address, "direct"))
        .await
        .unwrap();
    assert_eq!(nodes.len(), 1, "before routing starts");
    assert_eq!(requests.lock().len(), 2);
}

#[tokio::test]
async fn a_group_override_goes_through_the_group_whatever_the_rules_say() {
    let (address, requests) = server().await;
    let (routing, dials) = routing("direct");
    let nodes = manager(routing)
        .fetch(&subscription(address, "proxy"))
        .await
        .unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(dials.load(Ordering::SeqCst), 1);
    assert_eq!(requests.lock().len(), 1);
}

#[tokio::test]
async fn a_fetch_through_a_chain_crosses_every_hop() {
    use crate::test_support::{socks5_chain, socks5_relay};

    for group_exit in [false, true] {
        let (address, requests) = server().await;
        let front = socks5_relay().await;
        let land = socks5_relay().await;
        let [chain, leaf, exit] = socks5_chain(&front, &land);
        let (nodes, exit) = if group_exit {
            (vec![leaf, exit], Some("land".into()))
        } else {
            (vec![chain, leaf, exit], None)
        };
        let config = Config {
            groups: vec![Group {
                name: "proxy".into(),
                nodes: vec![nodes[0].id],
                exit,
                ..Default::default()
            }],
            nodes,
            ..Default::default()
        };
        let routing = SharedOutbounds {
            published: {
                let router = Arc::new(Router::new(&[], "direct").unwrap());
                let groups = Arc::new(GroupManager::new(&config.groups, &config.nodes));
                let runtime = Arc::new(
                    honk_outbound::runtime::OutboundRuntimeRegistry::build(&config.nodes).unwrap(),
                );
                crate::control::PublishedGenerationHandle::fixture(
                    Arc::new(config),
                    router,
                    groups,
                    runtime,
                )
            },
            proxy_registry: Arc::new(ProxyRegistry::default_resolver().unwrap()),
        };
        let fetched = manager(routing)
            .fetch(&subscription(address, "proxy"))
            .await
            .unwrap();
        assert!(matches!(fetched.as_slice(), [node] if node.name == "node"));
        assert_eq!(requests.lock().len(), 1);
        assert_eq!(*front.requests.lock(), [land.addr]);
        assert_eq!(*land.requests.lock(), [address]);
    }
}

async fn accept_prefix_request(listener: &TcpListener, exit: SocketAddr) -> tokio::net::TcpStream {
    let (mut peer, _) = listener.accept().await.unwrap();
    let mut greeting = [0; 3];
    peer.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 1, 0]);
    peer.write_all(&[5, 0]).await.unwrap();
    let mut request = [0; 10];
    peer.read_exact(&mut request).await.unwrap();
    assert_eq!(&request[..4], &[5, 1, 0, 1]);
    assert_eq!(
        SocketAddr::from((
            [request[4], request[5], request[6], request[7]],
            u16::from_be_bytes([request[8], request[9]]),
        )),
        exit,
    );
    peer
}

#[tokio::test]
async fn dns_and_downloads_share_current_prefix_failures_without_double_charging_retries() {
    use crate::dns::forwarder::{DnsUpstreamPool, build_dns_query};
    use crate::dns::routing::DnsRouter;
    use crate::dns::upstream_pool::UpstreamPool;
    use crate::test_support::{socks5_chain, socks5_relay};
    use honk_config::dns::{DnsRouting, DnsUpstream};
    use honk_config::group::GroupPolicy;
    use honk_config::types::DnsProtocol;
    use honk_outbound::alive::AliveDialerSet;
    use honk_outbound::runtime::OutboundRuntimeRegistry;

    const REFUSED: [u8; 10] = [5, 5, 0, 1, 0, 0, 0, 0, 0, 0];
    tokio::time::timeout(Duration::from_secs(5), async {
        let bad = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good = socks5_relay().await;
        let exit = socks5_relay().await;
        let [_, good_node, exit_node] = socks5_chain(&good, &exit);
        let bad_node =
            Node::from_share_link(&format!("socks5://{}#bad", bad.local_addr().unwrap())).unwrap();
        let mut config = Config {
            groups: vec![Group {
                name: "control".into(),
                policy: GroupPolicy::Fallback,
                nodes: vec![bad_node.id, good_node.id],
                exit: Some(exit_node.name.clone()),
                final_outbound: Some("block".into()),
                ..Default::default()
            }],
            nodes: vec![bad_node, good_node, exit_node],
            ..Default::default()
        };
        config.ensure_builtin_nodes();
        let config = Arc::new(config);
        let alive = Arc::new(AliveDialerSet::new());
        let publish = || {
            let manager = Arc::new(GroupManager::with_alive_set(
                &config.groups,
                &config.nodes,
                Some(Arc::clone(&alive)),
            ));
            manager.publish_route_health();
            manager
        };
        let registry = Arc::new(ProxyRegistry::default_resolver().unwrap());
        let generation = Arc::new(OutboundRuntimeRegistry::build(&config.nodes).unwrap());
        let routing = SharedOutbounds {
            published: {
                let router = Arc::new(Router::new(&[], "direct").unwrap());
                let groups = publish();
                let runtime = Arc::clone(&generation);
                crate::control::PublishedGenerationHandle::fixture(
                    Arc::clone(&config),
                    router,
                    groups,
                    runtime,
                )
            },
            proxy_registry: Arc::clone(&registry),
        };
        let client = manager(routing.clone());
        let (origin, requests) = server().await;
        let sub = subscription(origin, "control");

        for cancelled in [true, false] {
            let mut fetch = Box::pin(client.fetch(&sub));
            let mut peer = tokio::select! {
                peer = accept_prefix_request(&bad, exit.addr) => peer,
                _ = &mut fetch => panic!("the first prefix must be attempted"),
            };
            if cancelled {
                drop(fetch);
                assert_eq!(peer.read(&mut [0; 1]).await.unwrap(), 0);
            } else {
                routing
                    .published
                    .update_for_test(|g| g.group_manager = publish());
                peer.write_all(&REFUSED).await.unwrap();
                assert!(
                    fetch
                        .await
                        .unwrap_err()
                        .to_string()
                        .contains("connection_failed")
                );
            }
        }

        let dns_origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dns = UpstreamPool::new_with_proxy(
            &[DnsUpstream {
                name: "dns".into(),
                address: dns_origin.local_addr().unwrap().to_string(),
                protocol: DnsProtocol::Udp,
                tls_server_name: None,
                outbound: Some("control".into()),
            }],
            Arc::new(DnsRouter::new(&DnsRouting::default()).unwrap()),
            Some(registry),
            config.nodes.clone(),
            config.groups.clone(),
        )
        .unwrap()
        .with_group_manager_snapshot(routing.published.load().group_manager.clone().clone());
        dns.set_runtime_generation(generation).unwrap();
        let query = build_dns_query("control.example", 1);
        let (answer, ()) = tokio::join!(dns.query("dns", &query), async {
            for _ in 0..4 {
                accept_prefix_request(&bad, exit.addr)
                    .await
                    .write_all(&REFUSED)
                    .await
                    .unwrap();
            }
        });
        let error = answer.unwrap_err();
        assert_eq!(
            honk_outbound::proxy::dial_failure_scope(error.as_ref()),
            honk_outbound::proxy::DialFailureScope::Prefix(1),
        );
        dns.close().await;

        // TCP gates a failed prefix after ten distinct attempts. The four physical
        // DNS dials above contribute one, and the retired fetch contributes none.
        for _ in 0..9 {
            let mut fetch = Box::pin(client.fetch(&sub));
            let mut peer = tokio::select! {
                peer = accept_prefix_request(&bad, exit.addr) => peer,
                _ = &mut fetch => panic!("retries or an old download gated the prefix early"),
            };
            peer.write_all(&REFUSED).await.unwrap();
            assert!(
                fetch
                    .await
                    .unwrap_err()
                    .to_string()
                    .contains("connection_failed")
            );
        }
        let fetched = tokio::select! {
            fetched = client.fetch(&sub) => fetched.unwrap(),
            _ = bad.accept() => panic!("the tenth distinct failure must gate the prefix"),
        };
        assert_eq!(fetched.len(), 1);
        assert_eq!(*good.requests.lock(), [exit.addr]);
        assert_eq!(*exit.requests.lock(), [origin]);
        assert_eq!(requests.lock().len(), 1);
    })
    .await
    .expect("control traffic should select the remaining prefix");
}

/// Group `score` holds two nodes dialed through [`Tunnel`], and no rule applies.
fn scored_routing() -> (SharedOutbounds, Arc<AtomicUsize>, [Node; 2]) {
    let nodes = ["a", "b"].map(|name| {
        let mut node = Node {
            name: name.into(),
            outbound: OutboundConfig::from_protocol(NodeProtocol::Socks5),
            address: "192.0.2.1".into(),
            port: 1080,
            ..Default::default()
        };
        node.id = node.derive_id();
        node
    });
    let config = Config {
        groups: vec![Group {
            name: "score".into(),
            policy: honk_config::group::GroupPolicy::Score,
            nodes: nodes.iter().map(|node| node.id).collect(),
            ..Default::default()
        }],
        nodes: nodes.to_vec(),
        ..Default::default()
    };
    let dials = Arc::new(AtomicUsize::new(0));
    let mut proxy_registry = ProxyRegistry::new();
    proxy_registry.register(ProtocolEntry::new(
        NodeProtocol::Socks5,
        Arc::new(Tunnel {
            dials: Arc::clone(&dials),
            refuse: false,
        }),
    ));
    let routing = SharedOutbounds {
        published: {
            let router = Arc::new(Router::new(&[], "direct").unwrap());
            let groups = Arc::new(GroupManager::new(&config.groups, &config.nodes));
            let runtime =
                Arc::new(honk_outbound::runtime::OutboundRuntimeRegistry::build(&[]).unwrap());
            crate::control::PublishedGenerationHandle::fixture(
                Arc::new(config),
                router,
                groups,
                runtime,
            )
        },
        proxy_registry: Arc::new(proxy_registry),
    };
    (routing, dials, nodes)
}

async fn decide_score(
    routing: &SharedOutbounds,
    host: &str,
    strict_resolver: Option<&str>,
) -> crate::download_route::Route {
    routing
        .outbounds()
        .decide(
            Some("score"),
            "subscription.download_detour",
            "subscription download",
            (host, 80),
            None,
            strict_resolver,
        )
        .await
        .unwrap()
        .route
}

async fn selected(routing: &SharedOutbounds) -> uuid::Uuid {
    match decide_score(routing, "127.0.0.1", None).await {
        crate::download_route::Route::Proxy { proxy, .. } => proxy.target.node.id,
        _ => panic!("the Score group resolves to a proxy leaf"),
    }
}

/// The fetch is the Score business it was planned as: admitted before it
/// runs, so the next selection rotates off the node it used.
#[tokio::test]
async fn a_score_group_fetch_is_admitted_and_rotates_the_next_selection() {
    let (address, _) = server().await;
    let (routing, dials, nodes) = scored_routing();
    assert_eq!(selected(&routing).await, nodes[0].id);
    assert_eq!(
        selected(&routing).await,
        nodes[0].id,
        "an unbegun plan does not rotate"
    );
    let starts = || {
        routing
            .published
            .load()
            .group_manager
            .score_state()
            .root_business_starts()
    };
    assert_eq!(starts(), 0);
    manager(routing.clone())
        .fetch(&subscription(address, "score"))
        .await
        .unwrap();
    assert_eq!(dials.load(Ordering::SeqCst), 1);
    assert_eq!(starts(), 1, "the executed fetch was admitted");
    assert_eq!(selected(&routing).await, nodes[1].id);
}

/// Redirect hops continue the first hop's business: they are not new starts
/// that advance Score rotation again.
#[tokio::test]
async fn a_redirect_chain_is_one_score_business() {
    let (address, requests) = serve(|path| {
        if path == "/sub" {
            redirect("302 Found", "/next")
        } else {
            ok()
        }
    })
    .await;
    let (routing, dials, _) = scored_routing();
    manager(routing.clone())
        .fetch(&subscription(address, "score"))
        .await
        .unwrap();
    assert_eq!(requests.lock().len(), 2);
    assert_eq!(dials.load(Ordering::SeqCst), 2);
    assert_eq!(
        routing
            .published
            .load()
            .group_manager
            .score_state()
            .root_business_starts(),
        1
    );
}

/// Admission is refused for a plan that was already spent, as for a node that
/// left its pool; that route has no usable node and the download never runs.
#[tokio::test]
async fn a_refused_score_admission_leaves_no_usable_node() {
    let (routing, _, _) = scored_routing();
    let crate::download_route::Route::Proxy { feedback, .. } =
        decide_score(&routing, "127.0.0.1", None).await
    else {
        panic!("the Score group resolves to a proxy leaf");
    };
    let feedback = feedback.unwrap();
    let mut original = None;
    let admit = |original: &mut _| {
        crate::download_route::admit(
            Some(&feedback),
            original,
            Some("score"),
            "subscription download",
        )
    };
    let _admitted = admit(&mut original).ok().unwrap();
    assert!(original.is_some(), "the first admission is the original");
    let Err(crate::download_route::Failed::Route(error)) = admit(&mut original) else {
        panic!("the spent plan is refused");
    };
    let unusable = error
        .downcast_ref::<crate::download_route::NoUsableNode>()
        .unwrap();
    assert_eq!(unusable.outbound, "score");
}

/// A carrier that cannot be dialed is a failure of that node, not a client
/// cancellation that Score would ignore.
#[test]
fn a_failed_download_settles_as_failure_not_cancellation() {
    use crate::download_route::settlement;
    use honk_outbound::group::ScoreOutcome;
    assert_eq!(settlement(&Err("connection_failed")), ScoreOutcome::Other);
    assert_eq!(settlement(&Err("tls_failed")), ScoreOutcome::Other);
    assert_eq!(settlement(&Err("download_timeout")), ScoreOutcome::Timeout);
}

/// A forced group's host is never looked up through the system resolver when
/// the request names its own resolver, whose failure leaves the family unknown.
#[tokio::test]
async fn a_forced_group_with_a_strict_resolver_never_falls_back_to_system_dns() {
    // The bootstrap resolver is process-global; isolate it from parallel core tests.
    if crate::test_support::run_exact_in_child(
        "HONK_STRICT_RESOLVER_ROUTE_CHILD",
        "subscription::route::tests::routed::a_forced_group_with_a_strict_resolver_never_falls_back_to_system_dns",
    ) {
        return;
    }
    honk_outbound::bootstrap::set_global(None);
    let (routing, _, _) = scored_routing();
    let family = |route| match route {
        crate::download_route::Route::Proxy { feedback, .. } => {
            feedback.unwrap().context().target_family
        }
        _ => panic!("the Score group resolves to a proxy leaf"),
    };
    assert!(
        family(decide_score(&routing, "localhost", None).await).is_some(),
        "without a strict resolver /etc/hosts answers"
    );
    assert_eq!(
        family(decide_score(&routing, "localhost", Some("")).await),
        None
    );
}

/// On a fresh install the rules may send a subscription to a group of the
/// nodes it supplies itself. The fetch fails with a specific error and never
/// goes direct.
#[tokio::test]
async fn a_route_with_no_usable_node_fails_specifically_and_never_goes_direct() {
    let (address, requests) = server().await;
    for (rules, detour) in [("own", ""), ("direct", "own")] {
        let (routing, dials) = routing(rules);
        let error = manager(routing)
            .fetch(&subscription(address, detour))
            .await
            .unwrap_err();
        assert_eq!(failure_code(&error), "route_unavailable", "{error:#}");
        let message = error.to_string();
        assert!(message.contains("'own-provider'"), "{message}");
        assert!(message.contains("'own'"), "{message}");
        assert!(message.contains("route: direct"), "{message}");
        assert_eq!(dials.load(Ordering::SeqCst), 0);
    }
    assert!(requests.lock().is_empty(), "nothing reached the host");
}

/// Routing starts after the first fetch grace period, so a routed
/// subscription restores its cache there and fetches once routing is handed
/// over. A failure then is recorded for the provider and the cache stays.
#[tokio::test]
async fn cached_content_keeps_working_while_the_route_cannot_carry_the_fetch() {
    let (address, requests) = server().await;
    let temp = tempfile::tempdir().unwrap();
    let store = SubscriptionStore::in_dir(temp.path());
    let sub = subscription(address, "");
    store
        .store_content(&sub, "socks5://127.0.0.1:1081#cached".into())
        .await
        .unwrap();
    let mut config = Config {
        subscriptions: vec![sub.clone()],
        ..Default::default()
    };
    let mut supervisor =
        SubscriptionSupervisor::prepare(&mut config, Some(store.clone()), Vec::new())
            .await
            .unwrap();
    assert!(
        config
            .nodes
            .iter()
            .any(|node| node.name.ends_with("cached")),
        "the cache is restored at startup"
    );
    assert!(requests.lock().is_empty(), "the fetch waits for routing");

    let (routing, _) = routing("own");
    supervisor.route_through(routing);
    let (merge_tx, _merges) = tokio::sync::mpsc::channel(4);
    supervisor.start(merge_tx);
    let handle = supervisor.handle();
    let load = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let load = crate::subscription::supervisor::ProviderLoad::from((handle.as_ref(), &sub));
            if load.error.is_some() {
                return load;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(load.error, Some("route_unavailable"));
    assert_eq!(load.fetch, None);
    assert!(load.cached, "the restored nodes stay in service");
    assert!(requests.lock().is_empty(), "never fetched direct");
    let cached = store.load_nodes(&sub).await.unwrap().unwrap();
    assert_eq!(cached.len(), 1);
    supervisor.shutdown().await.unwrap();
}

fn credentialed(address: SocketAddr) -> Subscription {
    let mut subscription = subscription(address, "");
    subscription.url = format!("http://user:pass@{address}/sub");
    subscription.headers.push(SubscriptionHeader {
        key: "Cookie".into(),
        value: "session=1".into(),
    });
    subscription
}

/// base64("user:pass"), lowercased like the kept heads.
const BASIC: &str = "authorization: basic dxnlcjpwyxnz";

#[tokio::test]
async fn userinfo_is_sent_as_basic_auth_and_never_in_host() {
    let (address, requests) = server().await;
    let (routing, _) = routing("direct");
    manager(routing)
        .fetch(&credentialed(address))
        .await
        .unwrap();
    let head = &requests.lock()[0];
    assert!(head.contains(&format!("host: {address}\r\n")), "{head}");
    assert!(!head.contains("user:pass") && !head.contains('@'), "{head}");
    assert!(head.contains(BASIC), "{head}");
}

#[tokio::test]
async fn a_redirect_to_another_origin_drops_credentials() {
    let (target, target_requests) = server().await;
    let location = format!("http://{target}/sub");
    let (origin, origin_requests) = serve(move |_| redirect("302 Found", &location)).await;
    let (routing, _) = routing("direct");
    manager(routing).fetch(&credentialed(origin)).await.unwrap();
    let first = &origin_requests.lock()[0];
    assert!(
        first.contains(BASIC) && first.contains("cookie: session=1"),
        "{first}"
    );
    let second = &target_requests.lock()[0];
    assert!(
        !second.contains("authorization") && !second.contains("cookie"),
        "{second}"
    );
    assert!(second.contains("x-token: abc"), "other headers stay");
}

#[tokio::test]
async fn a_redirect_within_the_origin_keeps_credentials() {
    let (address, requests) = serve(|path| {
        if path == "/sub" {
            redirect("307 Temporary Redirect", "/next")
        } else {
            ok()
        }
    })
    .await;
    let (routing, _) = routing("direct");
    manager(routing)
        .fetch(&credentialed(address))
        .await
        .unwrap();
    let requests = requests.lock();
    assert_eq!(requests.len(), 2);
    assert!(
        requests
            .iter()
            .all(|head| head.contains(BASIC) && head.contains("cookie: session=1"))
    );
}

/// A configured Host names the first authority, so a hop to another origin
/// drops it and the request names the new one.
#[tokio::test]
async fn a_redirect_to_another_origin_drops_a_configured_host() {
    let (target, target_requests) = server().await;
    let location = format!("http://{target}/sub");
    let (origin, origin_requests) = serve(move |_| redirect("302 Found", &location)).await;
    let mut sub = subscription(origin, "");
    sub.headers.push(SubscriptionHeader {
        key: "Host".into(),
        value: "subscription.example".into(),
    });
    let (routing, _) = routing("direct");
    manager(routing).fetch(&sub).await.unwrap();
    let first = &origin_requests.lock()[0];
    assert!(first.contains("host: subscription.example\r\n"), "{first}");
    let second = &target_requests.lock()[0];
    assert!(second.contains(&format!("host: {target}\r\n")), "{second}");
    assert!(!second.contains("subscription.example"), "{second}");
}

/// Each followed hop names the previous URL as Referer, without its userinfo
/// or fragment.
#[tokio::test]
async fn each_followed_redirect_sends_the_previous_url_as_referer() {
    let (address, requests) = serve(|path| match path {
        "/sub" => redirect("302 Found", "/next#part"),
        "/next" => redirect("307 Temporary Redirect", "/last"),
        _ => ok(),
    })
    .await;
    let (routing, _) = routing("direct");
    manager(routing)
        .fetch(&credentialed(address))
        .await
        .unwrap();
    let requests = requests.lock();
    assert_eq!(requests.len(), 3);
    assert!(!requests[0].contains("referer"), "{}", requests[0]);
    for (head, previous) in requests[1..].iter().zip(["/sub", "/next"]) {
        assert!(
            head.contains(&format!("referer: http://{address}{previous}\r\n")),
            "{head}"
        );
    }
}

/// The Referer rule is the direct fetch's, so an https page never names
/// itself to a plaintext hop.
#[test]
fn a_redirect_from_https_to_http_sends_no_referer() {
    use crate::subscription::follow_subscription_redirect;
    let referer = |previous: &str, next: &str| {
        let mut headers = http::HeaderMap::new();
        follow_subscription_redirect(
            &previous.parse().unwrap(),
            &next.parse().unwrap(),
            &mut headers,
        );
        headers.get(http::header::REFERER).cloned()
    };
    assert_eq!(
        referer("https://a.example/sub", "http://a.example/next"),
        None
    );
    assert_eq!(
        referer("https://u:p@a.example/sub#part", "https://b.example/next").unwrap(),
        "https://a.example/sub"
    );
}

/// A configured Authorization wins over the URL's userinfo; only one is sent.
#[tokio::test]
async fn a_configured_authorization_wins_over_userinfo() {
    let (address, requests) = server().await;
    let mut sub = credentialed(address);
    sub.headers.push(SubscriptionHeader {
        key: "Authorization".into(),
        value: "Bearer configured".into(),
    });
    let (routing, _) = routing("direct");
    manager(routing).fetch(&sub).await.unwrap();
    let head = &requests.lock()[0];
    assert_eq!(head.matches("authorization:").count(), 1, "{head}");
    assert!(head.contains("authorization: bearer configured"), "{head}");
}

/// As on the direct fetch, only a redirect status with a Location is
/// followed, only 4xx and 5xx fail, and any other answer's body is taken.
#[tokio::test]
async fn only_followed_redirects_are_followed_and_other_3xx_bodies_are_taken() {
    for (status, location) in [
        ("300 Multiple Choices", "Location: /next\r\n"),
        ("302 Found", ""),
    ] {
        let (address, requests) = serve(move |_| {
            format!(
                "HTTP/1.1 {status}\r\n{location}Content-Length: {}\r\nConnection: close\r\n\r\n{BODY}",
                BODY.len()
            )
        })
        .await;
        let (routing, _) = routing("direct");
        let nodes = manager(routing)
            .fetch(&subscription(address, ""))
            .await
            .unwrap();
        assert_eq!(nodes.len(), 1, "{status}");
        assert_eq!(requests.lock().len(), 1, "{status} is not followed");
    }
    let (address, _) = serve(|_| redirect("404 Not Found", "/next")).await;
    let (routing, _) = routing("direct");
    let error = manager(routing)
        .fetch(&subscription(address, ""))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("404"), "{error}");
}

/// A followed redirect whose Location is not text fails on both paths; its
/// body is never taken.
#[tokio::test]
async fn a_followed_redirect_with_a_location_that_is_not_text_fails() {
    let (address, _) = serve(|_| {
        let mut response = b"HTTP/1.1 302 Found\r\nLocation: /n\xffxt\r\n".to_vec();
        response.extend_from_slice(
            format!(
                "Content-Length: {}\r\nConnection: close\r\n\r\n{BODY}",
                BODY.len()
            )
            .as_bytes(),
        );
        response
    })
    .await;
    let (routing, _) = routing("direct");
    let routed = manager(routing).fetch(&subscription(address, "")).await;
    assert!(routed.is_err(), "routed fetch took the redirect body");
    let direct = SubscriptionManager::new()
        .unwrap()
        .fetch(&subscription(address, "direct"))
        .await;
    assert!(direct.is_err(), "direct fetch took the redirect body");
}

/// A redirect past the bound fails on the bound on both paths, before its
/// Location is read, even when that Location would fail on its own.
#[tokio::test]
async fn a_sixth_redirect_fails_on_the_bound_before_its_location_is_checked() {
    let (address, _) = serve(|path| match path {
        "/sub" => redirect("302 Found", "/1").into_bytes(),
        "/5" => b"HTTP/1.1 302 Found\r\nLocation: /n\xffxt\r\nContent-Length: 0\r\n\r\n".to_vec(),
        path => {
            let hop: u8 = path[1..].parse().unwrap();
            redirect("302 Found", &format!("/{}", hop + 1)).into_bytes()
        }
    })
    .await;
    let (routing, _) = routing("direct");
    let routed = manager(routing)
        .fetch(&subscription(address, ""))
        .await
        .unwrap_err();
    let direct = SubscriptionManager::new()
        .unwrap()
        .fetch(&subscription(address, "direct"))
        .await
        .unwrap_err();
    for error in [routed, direct] {
        assert!(
            format!("{error:#}").contains("redirected too many times"),
            "{error:#}"
        );
    }
}

/// The request asks for identity, so an answer that names identity is
/// taken and one that names a real encoding is not.
#[tokio::test]
async fn an_identity_content_encoding_is_accepted() {
    for (encoding, accepted) in [(" Identity ", true), ("gzip", false)] {
        let (address, _) = serve(move |_| {
            format!(
                "HTTP/1.1 200 OK\r\nContent-Encoding:{encoding}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{BODY}",
                BODY.len()
            )
        })
        .await;
        let (routing, _) = routing("direct");
        let result = manager(routing).fetch(&subscription(address, "")).await;
        assert_eq!(result.is_ok(), accepted, "{encoding}: {result:?}");
    }
}

/// The configured User-Agent goes out whether the rules pick a group or
/// direct.
#[tokio::test]
async fn the_configured_user_agent_is_sent_on_every_route() {
    for (rules, dialed) in [("proxy", 1), ("direct", 0)] {
        let (address, requests) = server().await;
        let (routing, dials) = routing(rules);
        let mut sub = subscription(address, "");
        sub.user_agent = Some("Clash-Verge/2.0".into());
        manager(routing).fetch(&sub).await.unwrap();
        assert_eq!(dials.load(Ordering::SeqCst), dialed, "{rules}");
        let head = &requests.lock()[0];
        assert_eq!(head.matches("user-agent:").count(), 1, "{rules}: {head}");
        assert!(
            head.contains("user-agent: clash-verge/2.0\r\n"),
            "{rules}: {head}"
        );
    }
}
