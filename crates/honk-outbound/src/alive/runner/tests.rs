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
    alive
        .run_cycle_for(Duration::from_secs(1), 1, true, false)
        .await;
    assert_eq!(alive.check_url_ips.read().as_slice(), &[cached]);
    for expected in [global, "udp", url] {
        assert_eq!(rx.try_recv().unwrap(), (score, expected.into(), true, 1));
    }
    assert!(rx.try_recv().is_err());
    alive.check_url_ips.write().clear();
    alive
        .run_cycle_for(Duration::from_secs(1), 1, true, false)
        .await;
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

type PendingHttp = (SocketAddr, tokio::sync::oneshot::Sender<HttpProbeResult>);
struct HeldHttp(tokio::sync::mpsc::UnboundedSender<PendingHttp>);

impl HttpProber for HeldHttp {
    fn probe_http(
        &self,
        _: Uuid,
        addr: SocketAddr,
        _: &str,
        _: Duration,
        _: ProbeCancellation,
    ) -> Pin<Box<dyn Future<Output = HttpProbeOutcome> + Send>> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.0.send((addr, tx)).unwrap();
        Box::pin(async move { rx.await.unwrap().into() })
    }
}

const URL: &str = "http://127.0.0.1/check";
const LIMIT: Duration = Duration::from_secs(1);

fn held_http(
    width: usize,
) -> (
    Arc<AliveDialerSet>,
    tokio::sync::mpsc::UnboundedReceiver<PendingHttp>,
) {
    let alive = Arc::new(AliveDialerSet::with_probe_concurrency(width));
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    *alive.http_prober.write() = Some(Arc::new(HeldHttp(tx)));
    *alive.check_url.write() = URL.into();
    let addr = "127.0.0.1:80".parse().unwrap();
    *alive.check_url_ips.write() = vec![addr];
    alive.sync_group_check_urls(&[("group".into(), URL.into())]);
    alive.url_check_ips.write().insert(URL.into(), vec![addr]);
    (alive, rx)
}

#[tokio::test(start_paused = true)]
async fn group_wake_uses_the_bounded_worker_width() {
    let (alive, mut requests) = held_http(2);
    alive.set_url_member_resolver(Some(Arc::new(|_| {
        (101..104)
            .map(|i| UrlProbeMember {
                tag: i.to_string(),
                leaf: Uuid::from_u128(i),
                native: None,
            })
            .collect()
    })));
    let task = tokio::spawn({
        let alive = alive.clone();
        async move {
            alive
                .probe_woken_custom_url_group("group", LIMIT, false)
                .await
        }
    });
    let mut take = async || {
        tokio::time::timeout(LIMIT, requests.recv())
            .await
            .expect("missing concurrent wake probe")
            .unwrap()
            .1
    };
    let first = take().await;
    let second = take().await;
    assert_eq!(alive.probe_semaphore.available_permits(), 0);
    first.send(HttpProbeResult::WarmSuccess(LIMIT)).unwrap();
    let third = take().await;
    for reply in [second, third] {
        reply.send(HttpProbeResult::WarmSuccess(LIMIT)).unwrap();
    }
    task.await.unwrap();
    assert_eq!(alive.probe_semaphore.available_permits(), 2);
}

#[tokio::test(start_paused = true)]
async fn wave_capacity_after_failed_ip_is_neutral_and_retryable() {
    let (alive, mut requests) = held_http(1);
    let id = Uuid::from_u128(101);
    alive.register_node(id, "test".into(), None);
    alive.node_registered_at.write().remove(&id);
    alive
        .check_url_ips
        .write()
        .insert(0, "127.0.0.2:80".parse().unwrap());
    let permit = alive.acquire_health_probe().unwrap();
    let mut cancel = permit.cancellation();
    cancel.score_wave = Some(alive.open_score_wave(true));
    let mut probe = std::pin::pin!(alive.probe_node_in(id, LIMIT, &cancel));
    assert!(futures_util::poll!(&mut probe).is_pending());
    let (addr, reply) = requests.try_recv().unwrap();
    assert_eq!(addr.ip().to_string(), "127.0.0.2");
    let mut queued = std::pin::pin!(alive.probe_semaphore.acquire());
    assert!(futures_util::poll!(&mut queued).is_pending());
    reply
        .send(HttpProbeResult::SetupFailure("first IP failed".into()))
        .unwrap();
    assert!(futures_util::poll!(&mut probe).is_pending());
    let held = queued.await.unwrap();
    assert!(!probe.await);
    let idx = alive_index(ProbeDomain::Tcp, IpVersion::V4);
    assert_eq!(
        alive.store.states.read()[&id][idx].consecutive_failures,
        0,
        "capacity must not charge the earlier miss"
    );
    drop(held);
    let mut retry = std::pin::pin!(alive.probe_url_in("tag", id, URL, LIMIT, None, &cancel));
    assert!(futures_util::poll!(&mut retry).is_pending());
    let (addr, reply) = requests.try_recv().unwrap();
    assert_eq!(addr.ip().to_string(), "127.0.0.1");
    reply.send(HttpProbeResult::WarmSuccess(LIMIT)).unwrap();
    assert!(retry.await);
}

#[tokio::test]
async fn same_wave_separates_budgets_and_retries_dropped_leaders() {
    let (alive, mut requests) = held_http(3);
    let id = Uuid::from_u128(101);
    alive.register_node(id, "test".into(), None);
    let permit = alive.acquire_health_probe().unwrap();
    let mut cancel = permit.cancellation();
    cancel.score_wave = Some(alive.open_score_wave(true));
    let run = |timeout| alive.probe_node_in(id, timeout, &cancel);
    let short = Duration::from_millis(50);
    let mut first = Box::pin(run(short));
    assert!(futures_util::poll!(&mut first).is_pending());
    let mut follower = Box::pin(run(short));
    assert!(futures_util::poll!(&mut follower).is_pending());
    assert_eq!(
        requests.len(),
        1,
        "equal budgets must share one in-flight measurement"
    );
    drop(first);
    assert!(requests.try_recv().unwrap().1.is_closed());
    assert!(futures_util::poll!(&mut follower).is_pending());
    let failed = requests.try_recv().unwrap().1;
    let mut long = std::pin::pin!(run(LIMIT));
    assert!(futures_util::poll!(&mut long).is_pending());
    let success = requests
        .try_recv()
        .expect("long budget inherited short flight")
        .1;
    failed
        .send(HttpProbeResult::ExchangeFailure("timeout".into()))
        .unwrap();
    success
        .send(HttpProbeResult::WarmSuccess(Duration::from_millis(200)))
        .unwrap();
    assert!(!follower.await);
    assert!(long.await);
    assert!(run(LIMIT).await);
    assert!(requests.is_empty());
}

async fn parked_health_loop(
    alive: &Arc<AliveDialerSet>,
) -> (
    std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>,
    Arc<std::sync::atomic::AtomicUsize>,
    std::task::Waker,
) {
    use std::sync::atomic::Ordering;
    use std::task::Context;

    let trigger_rx = alive.take_trigger_rx().expect("trigger rx");
    alive.health_control.lock().loop_running = true;
    let mode = alive.health_mode.subscribe();
    let automatic = alive.auto_probe_enabled.subscribe();
    let owner = HealthLoopGuard {
        alive: Arc::clone(alive),
        terminal: false,
    };
    // check_interval = 300s > 120s, base_cooldown = 5s: recovery_ticker would fire 24x if unparked.
    let mut loop_fut = Box::pin(Arc::clone(alive).run_health_check_loop(
        Duration::from_secs(300),
        Duration::from_secs(1),
        2,
        trigger_rx,
        mode,
        automatic,
        owner,
    ));
    let (counter, waker) = crate::test_support::counting_waker();
    let mut cx = Context::from_waker(&waker);

    // Drain initial random stagger tick (<= 5s) so the loop parks with regular ticker at +300s.
    assert!(loop_fut.as_mut().poll(&mut cx).is_pending());
    tokio::time::advance(Duration::from_secs(6)).await;
    loop {
        tokio::task::yield_now().await;
        if counter.swap(0, Ordering::SeqCst) == 0 {
            break;
        }
        assert!(loop_fut.as_mut().poll(&mut cx).is_pending());
    }
    assert_eq!(dead_node_count(alive), 0);
    assert!(!alive.has_recovery_work());

    counter.store(0, Ordering::SeqCst);
    tokio::time::advance(Duration::from_secs(120)).await;
    assert_eq!(
        counter.load(Ordering::SeqCst),
        0,
        "idle recovery_ticker must produce 0 wakeups over 120s when no recovery work exists"
    );
    (loop_fut, counter, waker)
}

#[tokio::test(start_paused = true)]
async fn running_idle_recovery_ticker_zero_wakeups_over_120s() {
    use std::sync::atomic::Ordering;
    use std::task::Context;

    let alive = Arc::new(AliveDialerSet::with_probe_concurrency(2));
    let id = Uuid::from_u128(777);
    alive.register_node(id, "healthy".into(), None);
    let (mut loop_fut, counter, waker) = parked_health_loop(&alive).await;
    let mut cx = Context::from_waker(&waker);

    // Marking a node dead must wake the parked recovery arm immediately.
    alive.apply_signal(HealthSignal::ForceDown(id, ProbeDomain::Tcp, IpVersion::V4));
    assert_eq!(dead_node_count(&alive), 1);
    assert!(
        counter.load(Ordering::SeqCst) >= 1,
        "dead transition must wake the parked health loop immediately"
    );
    assert!(loop_fut.as_mut().poll(&mut cx).is_pending());

    alive.close_health_admission();
    assert!(loop_fut.as_mut().poll(&mut cx).is_ready());
}

#[tokio::test(start_paused = true)]
async fn score_udp_breaker_trip_wakes_parked_recovery_ticker() {
    use crate::group::{
        GroupManager, ScoreOutcome, ScoreSelectionContext, ScoreTarget, SelectionNetwork,
    };
    use std::sync::atomic::Ordering;
    use std::task::Context;

    let alive = Arc::new(AliveDialerSet::with_probe_concurrency(2));
    let node = Node::from_share_link("socks5://127.0.0.1:1080#udp-score").unwrap();
    alive.register_node(node.id, node.name.clone(), None);
    let group = Group {
        name: "g".into(),
        policy: GroupPolicy::Score,
        nodes: vec![node.id],
        ..Default::default()
    };
    let manager = GroupManager::with_alive_set(&[group], &[node], Some(Arc::clone(&alive)));
    manager.publish_score_membership();

    let (mut loop_fut, counter, waker) = parked_health_loop(&alive).await;
    let mut cx = Context::from_waker(&waker);

    // Trip the Score UDP circuit breaker (TRIP = 3 consecutive node failures) while all nodes stay TCP-alive.
    let ctx = ScoreSelectionContext {
        network: SelectionNetwork::Udp,
        probe_domain: ProbeDomain::DataUdp,
        target_family: Some(IpVersion::V4),
        health_family: IpVersion::V4,
        target: Some(ScoreTarget::domain("example.com", 443)),
    };
    let now = Instant::now();
    for attempt in 0..3 {
        let plan = manager.selection_plan_for_target("g", &ctx);
        let flow = plan.entries[0]
            .feedback
            .as_ref()
            .unwrap()
            .admit(now)
            .unwrap();
        flow.finish(ScoreOutcome::NodeFailure, true, false, now);
        if attempt < 2 {
            assert!(!alive.has_recovery_work());
            assert_eq!(counter.load(Ordering::SeqCst), 0);
        }
    }

    assert_eq!(dead_node_count(&alive), 0);
    assert!(alive.has_recovery_work());
    assert!(
        counter.load(Ordering::SeqCst) >= 1,
        "tripping a Score UDP breaker must wake the parked recovery loop immediately"
    );

    // Polling re-arms recovery_ticker (5s) so recovery runs long before the 300s regular tick.
    counter.store(0, Ordering::SeqCst);
    assert!(loop_fut.as_mut().poll(&mut cx).is_pending());
    tokio::time::advance(Duration::from_secs(5)).await;
    assert!(
        counter.load(Ordering::SeqCst) >= 1,
        "re-armed recovery_ticker must fire at 5s after UDP breaker wake"
    );

    alive.close_health_admission();
    assert!(loop_fut.as_mut().poll(&mut cx).is_ready());
}

fn dead_node_count(alive: &AliveDialerSet) -> usize {
    let registered = alive.registered.read();
    let states = alive.store.states.read();
    registered
        .nodes
        .keys()
        .filter(|id| {
            states
                .get(*id)
                .is_some_and(|node| node.protocols.iter().any(|p| !p.alive))
        })
        .count()
}

#[tokio::test]
async fn custom_check_url_resolves_again_after_an_empty_answer() {
    if crate::bootstrap::run_global_test_in_child(
        "alive::runner::tests::custom_check_url_resolves_again_after_an_empty_answer",
    ) {
        return;
    }
    struct OfflineFallback(Arc<std::sync::atomic::AtomicUsize>);
    impl crate::bootstrap::NodeHostResolver for OfflineFallback {
        fn lookup(&self, host: &str) -> Option<crate::bootstrap::NodeHostLookup> {
            (host == "check.invalid").then(|| {
                self.0.fetch_add(1, Ordering::SeqCst);
                Box::pin(std::future::ready(Err(std::io::ErrorKind::NotFound.into())))
                    as crate::bootstrap::NodeHostLookup
            })
        }
    }
    let fallback_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    crate::bootstrap::set_node_host_resolver(Some(Arc::new(OfflineFallback(Arc::clone(
        &fallback_calls,
    )))));
    let alive = AliveDialerSet::with_probe_concurrency(1);
    let addr: SocketAddr = "192.0.2.1:80".parse().unwrap();
    let failed = std::sync::atomic::AtomicBool::new(false);
    *alive.resolver.write() = Some(Arc::new(move |_, _| {
        let first = !failed.swap(true, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            anyhow::ensure!(!first, "dns timeout");
            Ok(vec![addr])
        })
    }));
    let permit = alive.acquire_health_probe().unwrap();
    let cancel = permit.cancellation();
    let url = "http://check.invalid/";
    assert!(
        alive
            .check_ips_for_url(url, &cancel)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(alive.check_ips_for_url(url, &cancel).await.unwrap(), [addr]);
    assert_eq!(fallback_calls.load(Ordering::SeqCst), 1);
    crate::bootstrap::set_node_host_resolver(None);
}
