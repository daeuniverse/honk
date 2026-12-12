use super::*;
use crate::alive::{
    HttpProbeResult, HttpProber, UdpProbeDomains, UdpProbeOutcome, UdpProber, UrlProbeMember,
};
use honk_config::{
    group::{Group, GroupPolicy},
    node::Node,
};
use std::pin::Pin;

const CUSTOM: &str = "http://127.0.0.1/custom";
const GLOBAL: &str = "http://127.0.0.1/global";

struct Samples {
    manager: std::sync::Weak<GroupManager>,
    wave: Mutex<Option<Arc<Wave>>>,
}

impl HttpProber for Samples {
    fn probe_http(
        &self,
        id: Uuid,
        addr: SocketAddr,
        url: &str,
        timeout: Duration,
        cancel: ProbeCancellation,
    ) -> Pin<Box<dyn Future<Output = HttpProbeOutcome> + Send>> {
        let gm = self.manager.upgrade().unwrap();
        *self.wave.lock() = cancel.score_wave.clone();
        let url = url.to_owned();
        Box::pin(async move {
            let start = Instant::now();
            tokio::time::sleep(timeout * 3 / 4).await;
            let rtt = Duration::from_millis(if url == CUSTOM { 7 } else { 3 });
            cancel.measured(
                &gm,
                id,
                (ProbeDomain::Tcp, addr, &url, "HEAD"),
                start,
                Some(rtt),
            );
            HttpProbeResult::WarmSuccess(rtt).into()
        })
    }
}

impl UdpProber for Samples {
    fn probe_udp(
        &self,
        id: Uuid,
        _: UdpProbeDomains,
        timeout: Duration,
        cancel: ProbeCancellation,
    ) -> Pin<Box<dyn Future<Output = UdpProbeOutcome> + Send>> {
        let gm = self.manager.upgrade().unwrap();
        Box::pin(async move {
            let start = Instant::now();
            tokio::time::sleep(timeout / 2).await;
            let rtt = Duration::from_millis(4);
            cancel.measured(
                &gm,
                id,
                (
                    ProbeDomain::DnsUdp,
                    "127.0.0.1:53".parse().unwrap(),
                    "dns",
                    "query",
                ),
                start,
                Some(rtt),
            );
            UdpProbeOutcome {
                dns: Some(Ok(rtt)),
                data_path: None,
                observations: [None, None],
            }
        })
    }
}

#[tokio::test]
async fn serial_batches_custom_url_and_udp_recovery_live_until_publication() {
    let nodes = ["socks5://127.0.0.1:1101#a", "socks5://127.0.0.1:1102#b"]
        .map(|s| Node::from_share_link(s).unwrap());
    let ids = nodes.each_ref().map(|n| n.id);
    let groups = [("global", None), ("custom", Some(CUSTOM))].map(|(g, url)| Group {
        name: g.into(),
        nodes: ids.to_vec(),
        policy: GroupPolicy::Score,
        check_url: url.map(str::to_owned),
        ..Default::default()
    });
    let alive = Arc::new(AliveDialerSet::new());
    let gm = Arc::new(GroupManager::with_alive_set(
        &groups,
        &nodes,
        Some(alive.clone()),
    ));
    for n in &nodes {
        alive.register_node(n.id, n.name.clone(), Some(n.address.clone()));
    }
    alive.sync_group_check_urls(&[("custom".into(), CUSTOM.into())]);
    alive.set_url_member_resolver(Some(Arc::new(move |_| {
        ids.iter()
            .map(|&leaf| UrlProbeMember {
                leaf,
                tag: leaf.to_string(),
                native: None,
            })
            .collect()
    })));
    let udp =
        ScoreSelectionContext::aggregate(SelectionNetwork::Udp, ProbeDomain::DnsUdp, IpVersion::V4);
    let tcp =
        ScoreSelectionContext::aggregate(SelectionNetwork::Tcp, ProbeDomain::Tcp, IpVersion::V4);
    for g in &groups {
        for ctx in [&tcp, &udp] {
            gm.selection_plan_for_target(&g.name, ctx);
        }
    }
    let t = Instant::now() - Duration::from_secs(301);
    for _ in 0..3 {
        gm.score_route_for_group("global", ids[0], udp.clone())
            .unwrap()
            .admit(t)
            .unwrap()
            .finish(ScoreOutcome::NodeFailure, false, false, t);
    }
    let samples = Arc::new(Samples {
        manager: Arc::downgrade(&gm),
        wave: Default::default(),
    });
    alive
        .set_http_probe(samples.clone(), GLOBAL.into(), "HEAD".into())
        .await;
    alive.set_udp_probe(samples.clone());
    for _ in 0..2 {
        alive
            .run_health_check_cycle_concurrent(Duration::from_millis(24), 1)
            .await;
    }
    for (g, ms) in [("global", 3), ("custom", 7)] {
        let s = gm.shard(g, SelectionNetwork::Tcp).unwrap().lock();
        for id in ids {
            assert_eq!(
                s.members[&id].rtt,
                Some(Duration::from_millis(ms)),
                "late {g} sample"
            );
        }
    }
    assert_eq!(
        gm.shard("global", SelectionNetwork::Udp)
            .unwrap()
            .lock()
            .members[&ids[0]]
            .failures,
        0
    );
    let wave = samples.wave.lock().take().unwrap();
    let t = Instant::now();
    wave.record(
        &gm,
        ids[0],
        (
            ProbeDomain::Tcp,
            "127.0.0.1:80".parse().unwrap(),
            CUSTOM,
            "HEAD",
        ),
        t,
        t,
        Some(Duration::ZERO),
    );
    assert!(
        wave.readings.lock().is_none(),
        "a late recorder reopened the published cohort"
    );
}

#[tokio::test(start_paused = true)]
async fn emergency_http_cannot_own_a_regular_wave_measurement() {
    let node = Node::from_share_link("socks5://127.0.0.1:1101#a").unwrap();
    let groups = ["first", "second"].map(|name| Group {
        name: name.into(),
        nodes: vec![node.id],
        policy: GroupPolicy::Score,
        check_url: Some(GLOBAL.into()),
        ..Default::default()
    });
    let alive = Arc::new(AliveDialerSet::new());
    let gm = Arc::new(GroupManager::with_alive_set(
        &groups,
        std::slice::from_ref(&node),
        Some(alive.clone()),
    ));
    let id = node.id;
    alive.register_node(id, node.name, Some(node.address));
    alive.sync_group_check_urls(&groups.each_ref().map(|g| (g.name.clone(), GLOBAL.into())));
    alive.set_url_member_resolver(Some(Arc::new(move |group| {
        vec![UrlProbeMember {
            tag: group.into(),
            leaf: id,
            native: None,
        }]
    })));
    let samples = Arc::new(Samples {
        manager: Arc::downgrade(&gm),
        wave: Default::default(),
    });
    alive
        .set_http_probe(samples.clone(), GLOBAL.into(), "HEAD".into())
        .await;
    let timeout = Duration::from_secs(1);
    let mut external = std::pin::pin!(alive.probe_node(id, timeout));
    assert!(futures_util::poll!(&mut external).is_pending());
    assert!(samples.wave.lock().is_none());
    tokio::time::timeout(
        timeout * 2,
        alive.run_health_check_cycle_concurrent(timeout, 2),
    )
    .await
    .expect("wave blocked behind a non-wave probe");
    for g in groups {
        let state = gm.shard(&g.name, SelectionNetwork::Tcp).unwrap().lock();
        assert_eq!(
            state.members[&id].rtt,
            Some(Duration::from_millis(3)),
            "missing wave RTT"
        );
    }
    assert!(external.await);
}
