use super::*;
use honk_config::{
    group::{Group, GroupPolicy},
    node::Node,
};

struct Calls(
    std::sync::Weak<AliveDialerSet>,
    tokio::sync::mpsc::UnboundedSender<(Uuid, String, bool, usize)>,
);

impl Calls {
    fn record(&self, id: Uuid, label: &str, cancel: &ProbeCancellation) {
        let active = self.0.upgrade().unwrap().health_control.lock().active;
        self.1
            .send((id, label.into(), cancel.score_wave.is_some(), active))
            .unwrap();
    }
}

impl UdpProber for Calls {
    fn probe_udp(
        &self,
        id: Uuid,
        _: UdpProbeDomains,
        _: Duration,
        cancel: ProbeCancellation,
    ) -> Pin<Box<dyn Future<Output = UdpProbeOutcome> + Send>> {
        self.record(id, "udp", &cancel);
        Box::pin(async {
            UdpProbeOutcome {
                dns: Some(Ok(Duration::from_millis(1))),
                data_path: None,
                observations: [None, None],
            }
        })
    }
}

impl HttpProber for Calls {
    fn probe_http(
        &self,
        id: Uuid,
        _: SocketAddr,
        url: &str,
        _: Duration,
        cancel: ProbeCancellation,
    ) -> Pin<Box<dyn Future<Output = HttpProbeOutcome> + Send>> {
        self.record(id, url, &cancel);
        Box::pin(async { HttpProbeResult::WarmSuccess(Duration::from_millis(1)).into() })
    }
}

#[tokio::test]
async fn pressure_checks_only_subscribed_nodes_and_emergency_uses_one_permit() {
    let nodes = ["socks5://127.0.0.1:1011#a", "socks5://127.0.0.1:1012#b"]
        .map(|s| Node::from_share_link(s).unwrap());
    let [score, fixed] = nodes.each_ref().map(|n| n.id);
    let url = "http://127.0.0.1/custom";
    let global = "http://127.0.0.1/global";
    let groups = [
        ("score", GroupPolicy::Score, score),
        ("ordinary", GroupPolicy::Fallback, fixed),
    ]
    .map(|(g, policy, id)| Group {
        name: g.into(),
        nodes: vec![id],
        policy,
        check_url: Some(url.into()),
        ..Default::default()
    });
    let alive = Arc::new(AliveDialerSet::with_probe_concurrency(1));
    let _gm = crate::group::GroupManager::with_alive_set(&groups, &nodes, Some(alive.clone()));
    for n in nodes {
        alive.register_node(n.id, n.name, Some(n.address));
    }
    alive.set_selected_nodes(HashSet::from([fixed]));
    alive.sync_group_check_urls(&[
        ("score".into(), url.into()),
        ("ordinary".into(), url.into()),
    ]);
    alive.set_url_member_resolver(Some(Arc::new(move |g| {
        vec![UrlProbeMember {
            tag: g.into(),
            leaf: if g == "score" { score } else { fixed },
            native: None,
        }]
    })));
    let (sender, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let calls = Arc::new(Calls(Arc::downgrade(&alive), sender));
    alive.set_udp_probe(calls.clone());
    alive
        .set_http_probe(calls, global.into(), "HEAD".into())
        .await;
    let cached: SocketAddr = "127.0.0.2:80".parse().unwrap();
    *alive.check_url_ips.write() = vec![cached];
    alive.run_cycle(Duration::from_secs(1), 1, true).await;
    assert_eq!(alive.check_url_ips.read().as_slice(), &[cached]);
    for expected in [global, "udp", url] {
        assert_eq!(rx.try_recv().unwrap(), (score, expected.into(), true, 1));
    }
    assert!(rx.try_recv().is_err());
    alive.check_url_ips.write().clear();
    alive.run_cycle(Duration::from_secs(1), 1, true).await;
    assert_eq!(
        alive.check_url_ips.read().as_slice(),
        &["127.0.0.1:80".parse::<SocketAddr>().unwrap()]
    );
    while rx.try_recv().is_ok() {}
    let owner = alive.spawn_health_check_loop(Duration::from_secs(3600), Duration::from_secs(1));
    // Wait for the first regular tick before the trigger so no unrelated permit is active.
    tokio::time::timeout(Duration::from_secs(8), async {
        while !rx.recv().await.unwrap().2 {}
    })
    .await
    .unwrap();
    alive.trigger_probe(fixed);
    let active = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let (node, _, wave, active) = rx.recv().await.unwrap();
            if node == fixed && !wave {
                break active;
            }
        }
    })
    .await
    .unwrap();
    alive.shutdown_health_checks().await.unwrap();
    owner.await.unwrap();
    assert_eq!(active, 1);
}
