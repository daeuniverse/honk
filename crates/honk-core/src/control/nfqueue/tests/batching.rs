use super::*;
use crate::ebpf::mock::MockEbpfBackend;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

fn deadline(fixture: &DecisionFixture, remaining: Duration) {
    let cell = fixture.pending.matching_cell(fixture.identity).unwrap();
    let mut state = cell.state.lock();
    let CellState::Pending { started_at, .. } = &mut *state else {
        panic!("pending fixture")
    };
    *started_at = Instant::now() - HARD_HOLD_TIMEOUT + remaining;
}

fn pair(mut mock: MockEbpfBackend) -> (DecisionFixture, UdpInitLease, PendingUdpIdentity) {
    let key = FlowKey::new(
        "192.0.2.10:40001".parse().unwrap(),
        "198.51.100.20:443".parse().unwrap(),
    );
    mock.seed_staged_udp_flow(
        &key.tuples(),
        retained(42, UdpDecisionState::Pending, ROUTING_META_FLAG_PUBLISHED),
    );
    let fixture = pending_fixture_with(41, mock);
    let lease = match fixture.pending.endpoints.reserve_owned_or_enqueue(
        honk_datapath::ScopeId::HOST,
        key.client,
        key.destination,
        bytes::Bytes::from_static(b"second"),
        42,
        None,
        test_flow_slot(),
        &fixture.stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("second flow must initialize"),
    };
    let identity = PendingUdpVerdicts::identity_for_lease(&lease);
    fixture.pending.cells.insert(
        key,
        Arc::new(FlowCell::pending(
            identity,
            Instant::now(),
            HeldVerdict::test(2, Instant::now(), Arc::clone(&fixture.sink)),
            Arc::clone(&fixture.pending.flow_slots)
                .try_acquire_owned()
                .unwrap(),
        )),
    );
    fixture.stats.increment_udp_nfqueue_active_flows();
    (fixture, lease, identity)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn blocking_commit_leaves_the_worker_free_for_other_tasks() {
    let mut mock = MockEbpfBackend::new();
    mock.commit_delay = Some(Duration::from_millis(300));
    let fixture = pending_fixture_with(31, mock);
    let ticks = Arc::new(AtomicU32::new(0));
    let ticker = tokio::spawn({
        let ticks = Arc::clone(&ticks);
        async move {
            loop {
                tokio::time::sleep(Duration::from_millis(10)).await;
                ticks.fetch_add(1, Ordering::Relaxed);
            }
        }
    });

    let commit = tokio::spawn(async move {
        fixture
            .pending
            .activate_proxy(fixture.identity, &fixture.lease, 4, 0x3400)
            .await
            .unwrap();
    });
    tokio::time::timeout(Duration::from_secs(5), commit)
        .await
        .expect("commit must finish")
        .unwrap();
    ticker.abort();

    assert!(
        ticks.load(Ordering::Relaxed) >= 10,
        "blocking commit starved the only worker"
    );
}

#[tokio::test]
async fn expired_commits_are_rejected_at_dequeue_and_after_backend_lock() {
    for (remaining, after_lock_delay) in [
        (Duration::ZERO, None),
        (Duration::from_millis(200), Some(Duration::from_millis(400))),
    ] {
        let mock = MockEbpfBackend::new();
        let batches = Arc::clone(&mock.commit_batch_sizes);
        let fixture = pending_fixture_with(32, mock);
        deadline(&fixture, remaining);
        *fixture.pending.commits.after_lock_delay.lock() = after_lock_delay;
        let operation = fixture
            .pending
            .activate_proxy(fixture.identity, &fixture.lease, 4, 0);
        tokio::pin!(operation);
        assert!(futures::poll!(&mut operation).is_pending());
        assert!(
            !fixture.pending.commits.is_idle(),
            "request must be admitted before dequeue"
        );
        assert!(matches!(
            operation.await,
            Err(PendingUdpDecisionError::StaleIdentity)
        ));
        assert!(
            batches.lock().is_empty(),
            "expired commit reached the backend"
        );
        assert_eq!(*fixture.sink.lock(), vec![TestVerdict::Drop { id: 1 }]);
        fixture.pending.shutdown_commit_pump().await.unwrap();
    }
}

#[tokio::test]
async fn commit_rechecks_deadline_after_the_grace_period() {
    let mut mock = MockEbpfBackend::new();
    mock.commit_delay = Some(Duration::from_millis(400));
    let batches = Arc::clone(&mock.commit_batch_sizes);
    let trace = Arc::clone(&mock.commit_trace);
    let fixture = pending_fixture_with(34, mock);
    deadline(&fixture, Duration::from_millis(200));
    assert!(matches!(
        fixture
            .pending
            .activate_proxy(fixture.identity, &fixture.lease, 4, 0)
            .await,
        Err(PendingUdpDecisionError::StaleIdentity)
    ));
    assert_eq!(*batches.lock(), vec![1]);
    assert!(
        trace.lock().is_empty(),
        "expired post-grace request mutated maps"
    );
    assert_eq!(*fixture.sink.lock(), vec![TestVerdict::Drop { id: 1 }]);
    fixture.pending.shutdown_commit_pump().await.unwrap();
}

#[tokio::test]
async fn each_batch_item_rechecks_its_own_deadline_before_applying() {
    let mut mock = MockEbpfBackend::new();
    mock.commit_item_delay = Some((1, Duration::from_millis(400)));
    let batches = Arc::clone(&mock.commit_batch_sizes);
    let (fixture, second, second_id) = pair(mock);
    let second_cell = fixture.pending.matching_cell(second_id).unwrap();
    {
        let mut state = second_cell.state.lock();
        let CellState::Pending { started_at, .. } = &mut *state else {
            panic!("pending")
        };
        *started_at = Instant::now() - HARD_HOLD_TIMEOUT + Duration::from_millis(200);
    }
    let first = fixture
        .pending
        .activate_proxy(fixture.identity, &fixture.lease, 4, 0);
    let second = fixture.pending.activate_proxy(second_id, &second, 4, 0);
    let (first, second) = tokio::join!(biased; first, second);
    assert!(first.is_ok());
    assert!(matches!(
        second,
        Err(PendingUdpDecisionError::StaleIdentity)
    ));
    assert_eq!(*batches.lock(), vec![2]);
    assert_eq!(
        fixture
            .backend
            .read()
            .await
            .tc()
            .unwrap()
            .conn_state_lookup(&second_id.tuples())
            .unwrap()
            .unwrap()
            .state,
        UdpDecisionState::Pending as u8
    );
    fixture.pending.shutdown_commit_pump().await.unwrap();
}

#[tokio::test]
async fn batched_direct_decisions_keep_arm_verdict_and_activation_order() {
    let mock = MockEbpfBackend::new();
    let batches = Arc::clone(&mock.commit_batch_sizes);
    let trace = Arc::clone(&mock.commit_trace);
    let (fixture, second, second_id) = pair(mock);
    let first_cell = fixture.pending.matching_cell(fixture.identity).unwrap();
    {
        let mut state = first_cell.state.lock();
        let CellState::Pending { verdicts, .. } = &mut *state else {
            panic!("pending")
        };
        verdicts.push_back(HeldVerdict::test(
            3,
            Instant::now(),
            Arc::clone(&fixture.sink),
        ));
    }
    let first = fixture
        .pending
        .activate_direct(fixture.identity, fixture.lease, 0x1200);
    let second = fixture.pending.activate_direct(second_id, second, 0x1200);
    let (first, second) = tokio::join!(biased; first, second);
    first.unwrap();
    second.unwrap();
    assert_eq!(*batches.lock(), vec![2]);
    assert_eq!(
        trace.lock().as_slice(),
        &[
            (
                fixture.identity.owner.token,
                UdpDecisionTransition::ArmDirect(0x1200)
            ),
            (
                second_id.owner.token,
                UdpDecisionTransition::ArmDirect(0x1200)
            ),
            (
                fixture.identity.owner.token,
                UdpDecisionTransition::ActivateDirect(0x1200)
            ),
            (
                second_id.owner.token,
                UdpDecisionTransition::ActivateDirect(0x1200)
            ),
        ]
    );
    assert_eq!(
        fixture.sink.lock().as_slice(),
        &[1, 3, 2].map(|id| TestVerdict::Accept {
            id,
            mark: CLASSIFIED_MARK | 0x1200,
        })
    );
    fixture.pending.shutdown_commit_pump().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn cancelled_direct_waiter_leaves_its_lease_and_work_with_the_joined_pump() {
    let mut mock = MockEbpfBackend::new();
    mock.commit_delay = Some(Duration::from_millis(100));
    let mut fixture = pending_fixture_with(35, mock);
    let pending = Arc::clone(&fixture.pending);
    let started = Instant::now();
    let mut operation = Box::pin(pending.activate_direct(fixture.identity, fixture.lease, 0x1200));
    assert!(futures::poll!(&mut operation).is_pending());
    // Cancellation must drop the waiter, not the admitted request's lease.
    drop(operation);
    fixture.pending.shutdown_commit_pump().await.unwrap();
    assert!(
        started.elapsed() >= Duration::from_millis(100),
        "shutdown detached a blocking commit"
    );
    assert!(fixture.pending.commits.is_idle());
    let cell = fixture.pending.matching_cell(fixture.identity).unwrap();
    assert!(matches!(
        &*cell.state.lock(),
        CellState::ActiveDirect { .. }
    ));
    assert_eq!(
        fixture
            .backend
            .read()
            .await
            .tc()
            .unwrap()
            .conn_state_lookup(&fixture.identity.tuples())
            .unwrap()
            .unwrap()
            .state,
        UdpDecisionState::None as u8
    );
    assert_eq!(
        *fixture.sink.lock(),
        vec![TestVerdict::Accept {
            id: 1,
            mark: CLASSIFIED_MARK | 0x1200
        }]
    );
    assert!(fixture.fatal.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn fence_release_failure_never_acknowledges_an_applied_batch_as_success() {
    let mut mock = MockEbpfBackend::new();
    mock.commit_release_delay = Some(Duration::from_millis(100));
    mock.commit_release_fault = true;
    let (mut fixture, second, second_id) = pair(mock);
    let started = Instant::now();
    let first = fixture
        .pending
        .activate_proxy(fixture.identity, &fixture.lease, 4, 0);
    let second = fixture.pending.activate_proxy(second_id, &second, 4, 0);
    let (first, second) = tokio::join!(biased; first, second);
    assert!(matches!(first, Err(PendingUdpDecisionError::Fatal(_))));
    assert!(matches!(second, Err(PendingUdpDecisionError::Fatal(_))));
    assert!(
        started.elapsed() >= Duration::from_millis(100),
        "applied item replied before fence release"
    );
    assert!(fixture.fatal.try_recv().is_ok());
    assert_eq!(
        *fixture.sink.lock(),
        vec![TestVerdict::Drop { id: 1 }, TestVerdict::Drop { id: 2 }]
    );
    let backend = tokio::sync::RwLockReadGuard::map(fixture.backend.read().await, |backend| {
        backend.tc().unwrap()
    });
    assert!(
        backend
            .udp_flow_owner(
                fixture.identity.owner.token,
                backend
                    .conn_state_lookup(&fixture.identity.tuples())
                    .unwrap()
            )
            .is_err(),
        "model admitted through unresolved fence ownership"
    );
    drop(backend);
    fixture.pending.shutdown_commit_pump().await.unwrap();
}

#[tokio::test]
async fn cleanup_of_a_now_armed_request_does_not_stall_the_hold_watchdog() {
    let mut fixture = pending_fixture(45);
    fixture
        .pending
        .schedule_cleanup(CleanupRequest::Flow(fixture.identity));
    let cell = fixture.pending.matching_cell(fixture.identity).unwrap();
    {
        let mut state = cell.state.lock();
        let CellState::Pending { armed, .. } = &mut *state else {
            panic!("pending")
        };
        *armed = true;
    }
    tokio::time::timeout(Duration::from_millis(20), fixture.pending.watchdog_tick())
        .await
        .expect("armed cleanup blocked the independent watchdog");
    assert!(
        fixture
            .pending
            .scheduled_cleanups
            .lock()
            .contains(&CleanupRequest::Flow(fixture.identity))
    );
    assert!(fixture.fatal.try_recv().is_err());
    assert!(fixture.sink.lock().is_empty());
}

fn flow_key(port: u16) -> FlowKey {
    FlowKey::new(
        SocketAddr::from(([192, 0, 2, 10], port)),
        "198.51.100.20:443".parse().unwrap(),
    )
}

fn pause_gate() -> (
    Box<dyn FnMut() + Send>,
    tokio::sync::oneshot::Receiver<()>,
    std::sync::mpsc::Sender<()>,
) {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let (rel_tx, rel_rx) = std::sync::mpsc::channel();
    let mut tx = Some(tx);
    let hook = Box::new(move || {
        if let Some(tx) = tx.take() {
            let _ = tx.send(());
            let _ = rel_rx.recv();
        }
    });
    (hook, rx, rel_tx)
}

fn seed_pending(mock: &mut MockEbpfBackend, key: FlowKey, token: u32) {
    mock.seed_staged_udp_flow(
        &key.tuples(),
        retained(
            token,
            UdpDecisionState::Pending,
            ROUTING_META_FLAG_PUBLISHED,
        ),
    );
}

struct MultiFixture {
    pending: Arc<PendingUdpVerdicts>,
    backend: Arc<RwLock<Box<dyn crate::ebpf::PolicyBackend>>>,
    sink: Arc<Mutex<Vec<TestVerdict>>>,
    stats: Arc<StatsManager>,
    fatal: mpsc::Receiver<PendingUdpFatal>,
    tc_mut_calls: Arc<AtomicUsize>,
    retire_batch_sizes: Arc<Mutex<Vec<usize>>>,
}

impl MultiFixture {
    fn new(mock: MockEbpfBackend) -> Self {
        let tc_mut_calls = Arc::clone(&mock.tc_mut_calls);
        let retire_batch_sizes = Arc::clone(&mock.retire_batch_sizes);
        let backend: Arc<RwLock<Box<dyn crate::ebpf::PolicyBackend>>> =
            Arc::new(RwLock::new(Box::new(mock)));
        let stats = Arc::new(StatsManager::new());
        let (pending, fatal) = PendingUdpVerdicts::new(
            Arc::clone(&backend),
            Arc::new(UdpEndpointPool::new()),
            Arc::clone(&stats),
        );
        pending.open_admission();
        Self {
            pending: Arc::new(pending),
            backend,
            sink: Arc::new(Mutex::new(Vec::new())),
            stats,
            fatal,
            tc_mut_calls,
            retire_batch_sizes,
        }
    }

    fn add_verdict(
        &self,
        key: FlowKey,
        token: u32,
        verdict: HeldVerdict,
        started_at: Instant,
    ) -> (UdpInitLease, PendingUdpIdentity) {
        let EndpointReservation::Initializing(lease) =
            self.pending.endpoints.reserve_owned_or_enqueue(
                honk_datapath::ScopeId::HOST,
                key.client,
                key.destination,
                bytes::Bytes::from_static(b"payload"),
                token,
                None,
                test_flow_slot(),
                &self.stats,
            )
        else {
            panic!("flow must initialize")
        };
        let id = PendingUdpVerdicts::identity_for_lease(&lease);
        self.pending.cells.insert(
            key,
            Arc::new(FlowCell::pending(
                id,
                started_at,
                verdict,
                Arc::clone(&self.pending.flow_slots)
                    .try_acquire_owned()
                    .unwrap(),
            )),
        );
        self.stats.increment_udp_nfqueue_active_flows();
        (lease, id)
    }

    fn add(
        &self,
        key: FlowKey,
        token: u32,
        id: u64,
        started_at: Instant,
    ) -> (UdpInitLease, PendingUdpIdentity) {
        self.add_verdict(
            key,
            token,
            HeldVerdict::test(id, started_at, Arc::clone(&self.sink)),
            started_at,
        )
    }

    async fn conn_state(&self, key: FlowKey) -> Option<u8> {
        self.backend
            .read()
            .await
            .tc()
            .unwrap()
            .conn_state_lookup(&key.tuples())
            .unwrap()
            .map(|s| s.state)
    }
}

fn armed_pause_setup(
    token: u32,
) -> (
    MultiFixture,
    UdpInitLease,
    PendingUdpIdentity,
    tokio::sync::oneshot::Receiver<()>,
    std::sync::mpsc::Sender<()>,
) {
    let key = identity(token, 0).key;
    let mut mock = MockEbpfBackend::new();
    seed_pending(&mut mock, key, token);
    let (hook, entered_rx, release_tx) = pause_gate();
    mock.nfqueue_hooks.lock().after_commit_batch = Some(hook);
    let fixture = MultiFixture::new(mock);
    let (lease, id) = fixture.add(key, token, 1, Instant::now());
    (fixture, lease, id, entered_rx, release_tx)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelling_an_owned_armed_flow_waits_for_activation_even_past_hold_deadline() {
    for cross_deadline in [false, true] {
        let (mut fixture, lease, id, entered_rx, release_tx) =
            armed_pause_setup(if cross_deadline { 44 } else { 43 });
        let cell = fixture.pending.matching_cell(id).unwrap();
        let activation = tokio::spawn({
            let p = Arc::clone(&fixture.pending);
            async move { p.activate_direct(id, lease, 0x1200).await }
        });
        tokio::time::timeout(Duration::from_secs(1), entered_rx)
            .await
            .expect("ArmDirect must enter armed phase")
            .unwrap();
        if cross_deadline {
            {
                let mut state = cell.state.lock();
                let CellState::Pending {
                    started_at,
                    armed: true,
                    ..
                } = &mut *state
                else {
                    panic!("cell must remain armed")
                };
                *started_at = Instant::now() - HARD_HOLD_TIMEOUT - Duration::from_millis(10);
            }
            fixture.pending.watchdog_tick().await;
        }
        assert!(matches!(
            &*cell.state.lock(),
            CellState::Pending { armed: true, .. }
        ));
        let cancel = tokio::spawn({
            let p = Arc::clone(&fixture.pending);
            async move { p.cancel(id).await }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!cancel.is_finished(), "cancellation killed pump-owned work");
        assert!(fixture.fatal.try_recv().is_err());

        release_tx.send(()).unwrap();
        activation.await.unwrap().unwrap();
        cancel.await.unwrap().unwrap();
        assert!(matches!(
            &*cell.state.lock(),
            CellState::ActiveDirect { .. }
        ));
        assert_eq!(fixture.tc_mut_calls.load(Ordering::Relaxed), 1);
        assert_eq!(
            *fixture.sink.lock(),
            vec![TestVerdict::Accept {
                id: 1,
                mark: CLASSIFIED_MARK | 0x1200,
            }]
        );
        assert!(fixture.fatal.try_recv().is_err());
        fixture.pending.shutdown_commit_pump().await.unwrap();
    }
}

#[tokio::test]
async fn mixed_direct_and_proxy_batch_activates_direct_in_one_lock_and_drops_proxy_after_unlock() {
    let (direct_key, proxy_key) = (identity(41, 0).key, flow_key(40001));
    let mut mock = MockEbpfBackend::new();
    seed_pending(&mut mock, direct_key, 41);
    seed_pending(&mut mock, proxy_key, 42);
    let mut fixture = MultiFixture::new(mock);
    let (l1, id1) = fixture.add(direct_key, 41, 1, Instant::now());
    let (l2, id2) = fixture.add(proxy_key, 42, 2, Instant::now());

    let reader = fixture.backend.read().await;
    let operation = async {
        tokio::join!(biased;
            fixture.pending.activate_direct(id1, l1, 0x1200),
            fixture.pending.activate_proxy(id2, &l2, 4, 0),
        )
    };
    tokio::pin!(operation);
    assert!(futures::poll!(&mut operation).is_pending());
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    let (entered, blocked) = tokio::sync::oneshot::channel();
    let (release, released) = tokio::sync::oneshot::channel();
    let blocker = tokio::spawn({
        let backend = Arc::clone(&fixture.backend);
        async move {
            let writer = backend.write().await;
            let tc = writer.tc().unwrap();
            let d = tc
                .conn_state_lookup(&direct_key.tuples())
                .unwrap()
                .unwrap()
                .state;
            let p = tc
                .conn_state_lookup(&proxy_key.tuples())
                .unwrap()
                .unwrap()
                .state;
            entered.send((d, p)).unwrap();
            released.await.unwrap();
        }
    });
    tokio::task::yield_now().await;
    drop(reader);

    assert_eq!(
        blocked.await.unwrap(),
        (UdpDecisionState::None as u8, UdpDecisionState::Proxy as u8)
    );
    let (direct, proxy) = tokio::time::timeout(Duration::from_secs(1), operation)
        .await
        .expect("mixed batch must settle without re-acquiring ebpf W");
    direct.unwrap();
    proxy.unwrap();
    assert_eq!(
        *fixture.sink.lock(),
        vec![
            TestVerdict::Accept {
                id: 1,
                mark: CLASSIFIED_MARK | 0x1200,
            },
            TestVerdict::Drop { id: 2 },
        ]
    );
    assert_eq!(fixture.tc_mut_calls.load(Ordering::Relaxed), 1);
    release.send(()).unwrap();
    blocker.await.unwrap();
    assert!(fixture.fatal.try_recv().is_err());
    fixture.pending.shutdown_commit_pump().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn armed_direct_continuous_followers_complete_without_livelock_in_fifo_order() {
    let (mut fixture, lease, id, armed_rx, release_tx) = armed_pause_setup(62);
    let cell = fixture.pending.matching_cell(id).unwrap();
    let activation = tokio::spawn({
        let p = Arc::clone(&fixture.pending);
        async move { p.activate_direct(id, lease, 0x1200).await }
    });
    tokio::time::timeout(Duration::from_secs(1), armed_rx)
        .await
        .unwrap()
        .unwrap();

    for packet_id in 2..=17u64 {
        assert!(matches!(
            fixture.pending.ingest_existing(
                Arc::clone(&cell),
                id.owner.token,
                bytes::Bytes::from_static(b"armed burst"),
                HeldVerdict::test(packet_id, Instant::now(), Arc::clone(&fixture.sink)),
                None,
            ),
            NfqueueIngest::Queued
        ));
    }
    let stop_flood = Arc::new(AtomicBool::new(false));
    let flood = std::thread::spawn({
        let (pending, cell, sink, stop) = (
            Arc::clone(&fixture.pending),
            Arc::clone(&cell),
            Arc::clone(&fixture.sink),
            Arc::clone(&stop_flood),
        );
        move || {
            let (mut next_id, mut post_active) = (18u64, 0usize);
            while !stop.load(Ordering::Acquire) || post_active < 16 {
                let _ = pending.ingest_existing(
                    Arc::clone(&cell),
                    id.owner.token,
                    bytes::Bytes::from_static(b"flood"),
                    HeldVerdict::test(next_id, Instant::now(), Arc::clone(&sink)),
                    None,
                );
                next_id += 1;
                if stop.load(Ordering::Acquire) {
                    post_active += 1;
                }
            }
        }
    });
    release_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(2), activation)
        .await
        .expect("continuous follower flood must never livelock direct activation")
        .unwrap()
        .unwrap();
    stop_flood.store(true, Ordering::Release);
    flood.join().unwrap();

    let accepted: Vec<u64> = fixture
        .sink
        .lock()
        .iter()
        .filter_map(|v| match v {
            TestVerdict::Accept { id, mark } => {
                assert_eq!(*mark, CLASSIFIED_MARK | 0x1200);
                Some(*id)
            }
            TestVerdict::Drop { .. } => None,
        })
        .collect();
    assert!(accepted.len() >= 33);
    assert_eq!(&accepted[..17], &(1..=17u64).collect::<Vec<_>>()[..]);
    assert!(accepted.windows(2).all(|p| p[0] < p[1]));
    assert!(fixture.fatal.try_recv().is_err());
    fixture.pending.shutdown_commit_pump().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn armed_direct_failures_stay_fatal_wake_waiters_and_drop_guards() {
    #[derive(Clone, Copy)]
    enum Fault {
        EarlyVerdict,
        LateVerdict,
        ActivateErr,
        ActivateMismatch,
    }
    for (idx, fault) in [
        Fault::EarlyVerdict,
        Fault::LateVerdict,
        Fault::ActivateErr,
        Fault::ActivateMismatch,
    ]
    .into_iter()
    .enumerate()
    {
        let token = 63 + idx as u32;
        let key = identity(token, 0).key;
        let mut mock = MockEbpfBackend::new();
        seed_pending(&mut mock, key, token);
        let (hook, armed_rx, release_tx) = pause_gate();
        {
            let mut hooks = mock.nfqueue_hooks.lock();
            hooks.after_commit_batch = Some(hook);
            if matches!(fault, Fault::ActivateErr | Fault::ActivateMismatch) {
                hooks.on_activate_direct = Some(Box::new(move |_, _| {
                    Some(if matches!(fault, Fault::ActivateErr) {
                        Err(anyhow::anyhow!("injected activate direct backend error"))
                    } else {
                        Ok(UdpDecisionCommitResult::StateMismatch)
                    })
                }));
            }
        }
        let mut fixture = MultiFixture::new(mock);
        let (lease, id) = fixture.add(key, token, 1, Instant::now());
        let cell = fixture.pending.matching_cell(id).unwrap();
        if matches!(fault, Fault::EarlyVerdict) {
            let mut state = cell.state.lock();
            let CellState::Pending { verdicts, .. } = &mut *state else {
                panic!("pending")
            };
            verdicts.push_back(HeldVerdict::failure(Instant::now()));
            verdicts.push_back(HeldVerdict::test(
                3,
                Instant::now(),
                Arc::clone(&fixture.sink),
            ));
        }
        let activation = tokio::spawn({
            let p = Arc::clone(&fixture.pending);
            async move { p.activate_direct(id, lease, 0x1200).await }
        });
        tokio::time::timeout(Duration::from_secs(1), armed_rx)
            .await
            .unwrap()
            .unwrap();
        if matches!(fault, Fault::LateVerdict) {
            for held in [
                HeldVerdict::failure(Instant::now()),
                HeldVerdict::test(3, Instant::now(), Arc::clone(&fixture.sink)),
            ] {
                assert!(matches!(
                    fixture.pending.ingest_existing(
                        Arc::clone(&cell),
                        id.owner.token,
                        bytes::Bytes::new(),
                        held,
                        None,
                    ),
                    NfqueueIngest::Queued
                ));
            }
        }
        let cancel = tokio::spawn({
            let p = Arc::clone(&fixture.pending);
            async move { p.cancel(id).await }
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert!(!cancel.is_finished());

        release_tx.send(()).unwrap();
        assert!(matches!(
            activation.await.unwrap(),
            Err(PendingUdpDecisionError::Fatal(_))
        ));
        tokio::time::timeout(Duration::from_secs(1), cancel)
            .await
            .expect("wait_armed must wake on armed failure")
            .unwrap()
            .unwrap();
        assert!(matches!(&*cell.state.lock(), CellState::Dead { .. }));
        assert!(fixture.backend.try_write().is_ok());
        let expected_op = match fault {
            Fault::EarlyVerdict | Fault::LateVerdict => "NF_ACCEPT verdict",
            Fault::ActivateErr | Fault::ActivateMismatch => "activate direct",
        };
        assert_eq!(fixture.fatal.try_recv().unwrap().operation, expected_op);
        if matches!(fault, Fault::EarlyVerdict | Fault::LateVerdict) {
            assert_eq!(
                *fixture.sink.lock(),
                vec![
                    TestVerdict::Accept {
                        id: 1,
                        mark: CLASSIFIED_MARK | 0x1200,
                    },
                    TestVerdict::Drop { id: 3 },
                ]
            );
        }
        fixture.pending.shutdown_commit_pump().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_pump_panic_aborts_armed_cells_releases_lock_wakes_waiters_and_drops_guards() {
    for panic_in_activate in [false, true] {
        let base_token = if panic_in_activate { 74 } else { 71 };
        let base_port = if panic_in_activate { 40014 } else { 40011 };
        let keys = [
            identity(base_token, 0).key,
            flow_key(base_port),
            flow_key(base_port + 1),
        ];
        let mut mock = MockEbpfBackend::new();
        for (i, &key) in keys.iter().enumerate() {
            seed_pending(&mut mock, key, base_token + i as u32);
        }
        let (mut pause, armed_rx, release_tx) = pause_gate();
        {
            let mut hooks = mock.nfqueue_hooks.lock();
            if panic_in_activate {
                hooks.after_commit_batch = Some(pause);
                hooks.on_activate_direct =
                    Some(Box::new(|_, _| panic!("injected activate_direct panic")));
            } else {
                hooks.on_batch_item_after = Some(Box::new(move |index| {
                    if index == 1 {
                        pause();
                        panic!("injected commit_udp_batch panic");
                    }
                }));
            }
        }
        let mut fixture = MultiFixture::new(mock);
        let (l1, id1) = fixture.add(keys[0], base_token, 1, Instant::now());
        let (l2, id2) = fixture.add(keys[1], base_token + 1, 2, Instant::now());
        let (l3, id3) = fixture.add(keys[2], base_token + 2, 3, Instant::now());
        let (cell1, cell2) = (
            fixture.pending.matching_cell(id1).unwrap(),
            fixture.pending.matching_cell(id2).unwrap(),
        );

        let reader = fixture.backend.read().await;
        let ops = async {
            if panic_in_activate {
                let (r1, r2) = tokio::join!(biased;
                    fixture.pending.activate_direct(id1, l1, 0x1200),
                    fixture.pending.activate_direct(id2, l2, 0x1200),
                );
                (r1, r2, Err(PendingUdpDecisionError::StaleIdentity))
            } else {
                tokio::join!(biased;
                    fixture.pending.activate_direct(id1, l1, 0x1200),
                    fixture.pending.activate_proxy(id2, &l2, 4, 0),
                    fixture.pending.activate_direct(id3, l3, 0x1200),
                )
            }
        };
        tokio::pin!(ops);
        assert!(futures::poll!(&mut ops).is_pending());
        tokio::time::sleep(Duration::from_millis(10)).await;
        drop(reader);

        tokio::time::timeout(Duration::from_secs(1), armed_rx)
            .await
            .unwrap()
            .unwrap();
        let cancel1 = tokio::spawn({
            let p = Arc::clone(&fixture.pending);
            async move { p.cancel(id1).await }
        });
        let cancel2 = panic_in_activate.then(|| {
            let p = Arc::clone(&fixture.pending);
            tokio::spawn(async move { p.cancel(id2).await })
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        assert!(!cancel1.is_finished());
        assert!(cancel2.as_ref().is_none_or(|c| !c.is_finished()));

        release_tx.send(()).unwrap();
        let (r1, r2, r3) = ops.await;
        assert!(matches!(r1, Err(PendingUdpDecisionError::Fatal(_))));
        assert!(matches!(r2, Err(PendingUdpDecisionError::Fatal(_))));
        assert!(panic_in_activate || matches!(r3, Err(PendingUdpDecisionError::Fatal(_))));
        tokio::time::timeout(Duration::from_secs(1), cancel1)
            .await
            .expect("wait_armed must wake on CommitPump panic")
            .unwrap()
            .unwrap();
        if let Some(c) = cancel2 {
            tokio::time::timeout(Duration::from_secs(1), c)
                .await
                .expect("second armed waiter must wake")
                .unwrap()
                .unwrap();
        }
        assert!(fixture.backend.try_write().is_ok());
        assert!(matches!(&*cell1.state.lock(), CellState::Dead { .. }));
        assert_eq!(fixture.fatal.try_recv().unwrap().operation, "commit pump");
        if panic_in_activate {
            assert!(matches!(&*cell2.state.lock(), CellState::Dead { .. }));
            assert_eq!(
                *fixture.sink.lock(),
                vec![
                    TestVerdict::Accept {
                        id: 1,
                        mark: CLASSIFIED_MARK | 0x1200,
                    },
                    TestVerdict::Drop { id: 2 },
                ]
            );
        } else {
            assert!(fixture.sink.lock().contains(&TestVerdict::Drop { id: 1 }));
            assert!(fixture.sink.lock().contains(&TestVerdict::Drop { id: 2 }));
            fixture.pending.cancel_all().await;
            assert!(fixture.sink.lock().contains(&TestVerdict::Drop { id: 3 }));
        }
        fixture.pending.shutdown_commit_pump().await.unwrap();
    }
}

#[tokio::test]
async fn cancel_all_racing_with_commit_pump_never_triggers_false_state_mismatch() {
    let keys: Vec<_> = (0..10u16).map(|i| flow_key(41000 + i)).collect();
    let mut mock = MockEbpfBackend::new();
    for (i, &key) in keys.iter().enumerate() {
        seed_pending(&mut mock, key, 80 + i as u32);
    }
    let mut fixture = MultiFixture::new(mock);
    let mut flows = keys
        .iter()
        .enumerate()
        .map(|(i, &key)| fixture.add(key, 80 + i as u32, i as u64 + 1, Instant::now()));
    let [
        (l0, id0),
        (l1, id1),
        (l2, id2),
        (l3, id3),
        (l4, id4),
        (l5, id5),
    ] = std::array::from_fn(|_| flows.next().unwrap());
    let _unarmed: Vec<_> = flows.collect();

    let reader = fixture.backend.read().await;
    let ops = async {
        tokio::join!(biased;
            fixture.pending.activate_direct(id0, l0, 0x1200),
            fixture.pending.activate_direct(id1, l1, 0x1200),
            fixture.pending.activate_proxy(id2, &l2, 4, 0),
            fixture.pending.activate_proxy(id3, &l3, 4, 0),
            fixture.pending.block(id4, l4),
            fixture.pending.block(id5, l5),
        )
    };
    tokio::pin!(ops);
    assert!(futures::poll!(&mut ops).is_pending());
    tokio::time::sleep(Duration::from_millis(15)).await;

    let cancel_all = tokio::spawn({
        let p = Arc::clone(&fixture.pending);
        async move {
            p.cancel_all().await;
            p.wait_empty().await;
        }
    });
    tokio::time::sleep(Duration::from_millis(15)).await;
    drop(reader);

    let (r0, r1, r2, r3, r4, r5) = ops.await;
    for res in [r0, r1, r2, r3, r4, r5] {
        res.unwrap();
    }
    tokio::time::timeout(Duration::from_secs(2), cancel_all)
        .await
        .unwrap()
        .unwrap();
    assert!(
        fixture.fatal.try_recv().is_err(),
        "lock-rechecked cancel_all must never produce false fatal StateMismatch"
    );
    assert_eq!(*fixture.retire_batch_sizes.lock(), vec![4]);
    let expected = [
        Some(UdpDecisionState::None as u8),
        Some(UdpDecisionState::None as u8),
        Some(UdpDecisionState::Proxy as u8),
        Some(UdpDecisionState::Proxy as u8),
        Some(UdpDecisionState::Block as u8),
        Some(UdpDecisionState::Block as u8),
        None,
        None,
        None,
        None,
    ];
    for (&key, expected) in keys.iter().zip(expected) {
        assert_eq!(fixture.conn_state(key).await, expected);
    }
    fixture.pending.shutdown_commit_pump().await.unwrap();
}

#[tokio::test]
async fn cancel_all_and_watchdog_batch_retirements_and_drain_under_contention() {
    // Subtest A: watchdog_tick drains 64 pre-scheduled tokens then 64 overdue cells in 2 batches.
    // Subtest B: cancel_all blocks on contended ebpf W so wait_empty finishes without watchdog.
    for (contended, port_base, token_base) in [(false, 42000u16, 100u32), (true, 43000, 300)] {
        let mut mock = MockEbpfBackend::new();
        for i in 0..128u16 {
            seed_pending(&mut mock, flow_key(port_base + i), token_base + i as u32);
        }
        let mut fixture = MultiFixture::new(mock);
        let started_at = if contended {
            Instant::now()
        } else {
            Instant::now() - HARD_HOLD_TIMEOUT - Duration::from_millis(10)
        };
        let _leases: Vec<_> = (0..64u16)
            .map(|i| {
                fixture.add(
                    flow_key(port_base + i),
                    token_base + i as u32,
                    i as u64 + 1,
                    started_at,
                )
            })
            .collect();
        for i in 64..128u16 {
            fixture.pending.schedule_cleanup(CleanupRequest::Token {
                key: flow_key(port_base + i),
                decision_token: token_base + i as u32,
            });
        }
        if contended {
            let writer = fixture.backend.write().await;
            let drain = tokio::spawn({
                let p = Arc::clone(&fixture.pending);
                async move {
                    p.cancel_all().await;
                    p.wait_empty().await;
                }
            });
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert!(!drain.is_finished());
            drop(writer);
            tokio::time::timeout(Duration::from_secs(2), drain)
                .await
                .unwrap()
                .unwrap();
            assert!(fixture.pending.is_empty());
        } else {
            fixture.pending.watchdog_tick().await;
            assert!(fixture.pending.scheduled_cleanups.lock().is_empty());
        }
        assert_eq!(*fixture.retire_batch_sizes.lock(), vec![64, 64]);
        assert_eq!(fixture.sink.lock().len(), 64);
        assert!(fixture.fatal.try_recv().is_err());
    }

    // Subtest C: Flow StateMismatch remains fatal while Token StateMismatch stays non-fatal.
    let (flow_k, token_k) = (flow_key(44001), flow_key(44002));
    let mut mock = MockEbpfBackend::new();
    for (key, token) in [(flow_k, 501), (token_k, 502)] {
        mock.udp_conn_state_store(
            &key.tuples(),
            &retained(token, UdpDecisionState::Proxy, ROUTING_META_FLAG_PUBLISHED),
        )
        .unwrap();
    }
    let mut fixture = MultiFixture::new(mock);
    fixture.pending.schedule_cleanup(CleanupRequest::Token {
        key: token_k,
        decision_token: 502,
    });
    fixture.pending.drain_scheduled_cleanups().await;
    assert!(fixture.fatal.try_recv().is_err());
    assert_eq!(
        fixture.conn_state(token_k).await,
        Some(UdpDecisionState::Proxy as u8)
    );

    let (_lease, flow_id) = fixture.add(flow_k, 501, 1, Instant::now());
    fixture
        .pending
        .schedule_cleanup(CleanupRequest::Flow(flow_id));
    fixture.pending.drain_scheduled_cleanups().await;
    assert_eq!(
        fixture.fatal.try_recv().unwrap().operation,
        "abort pending flow"
    );
}

#[tokio::test]
async fn watchdog_tick_drains_full_scheduled_cleanups_before_expiring_overdue_cells() {
    let overdue_key = flow_key(45000);
    let mut mock = MockEbpfBackend::new();
    seed_pending(&mut mock, overdue_key, 9001);
    let mut fixture = MultiFixture::new(mock);
    let overdue = Instant::now() - HARD_HOLD_TIMEOUT - Duration::from_millis(10);
    let _lease = fixture.add(overdue_key, 9001, 1, overdue);

    for i in 0..MAX_SCHEDULED_CLEANUPS {
        fixture.pending.schedule_cleanup(CleanupRequest::Token {
            key: FlowKey::new(
                SocketAddr::from((
                    [192, 0, 2, 1 + (i / 4096) as u8],
                    10_000 + (i % 4096) as u16,
                )),
                "198.51.100.20:443".parse().unwrap(),
            ),
            decision_token: 10_000 + i as u32,
        });
    }
    assert_eq!(
        fixture.pending.scheduled_cleanups.lock().len(),
        MAX_SCHEDULED_CLEANUPS
    );

    fixture.pending.watchdog_tick().await;
    assert!(
        fixture.fatal.try_recv().is_err(),
        "draining full scheduled_cleanups before expiring overdue cells must avoid fatal maxlen overflow"
    );
    assert!(fixture.pending.scheduled_cleanups.lock().is_empty());
    assert_eq!(*fixture.sink.lock(), vec![TestVerdict::Drop { id: 1 }]);
    assert_eq!(fixture.conn_state(overdue_key).await, None);
    assert_eq!(
        *fixture.retire_batch_sizes.lock(),
        vec![1024, 1024, 1024, 1024, 1]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_all_and_wait_empty_wait_for_inflight_cancel_unarmed_retirement_and_verdict_drop() {
    let key = identity(91, 0).key;
    let mut mock = MockEbpfBackend::new();
    seed_pending(&mut mock, key, 91);
    let (hook, entered_rx, release_tx) = pause_gate();
    mock.nfqueue_hooks.lock().on_retire_batch = Some(hook);
    let mut fixture = MultiFixture::new(mock);
    let (_lease, id) = fixture.add(key, 91, 1, Instant::now());

    let cancel_task = tokio::spawn({
        let p = Arc::clone(&fixture.pending);
        async move { p.cancel(id).await }
    });
    tokio::time::timeout(Duration::from_secs(1), entered_rx)
        .await
        .expect("cancel_unarmed must enter backend retirement")
        .unwrap();
    assert!(matches!(
        &*fixture.pending.matching_cell(id).unwrap().state.lock(),
        CellState::Dead { .. }
    ));

    let drain_task = tokio::spawn({
        let p = Arc::clone(&fixture.pending);
        async move {
            p.cancel_all().await;
            p.wait_empty().await;
        }
    });
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        !drain_task.is_finished(),
        "cancel_all + wait_empty must not return before in-flight cancel_unarmed finishes retirement and drops guards"
    );
    assert!(fixture.sink.lock().is_empty());

    release_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(1), drain_task)
        .await
        .expect("drain must wake once cancel_unarmed finishes")
        .unwrap();
    assert_eq!(*fixture.sink.lock(), vec![TestVerdict::Drop { id: 1 }]);
    assert_eq!(fixture.conn_state(key).await, None);
    cancel_task.await.unwrap().unwrap();
    assert!(fixture.pending.is_empty());
    assert!(fixture.fatal.try_recv().is_err());
}

#[tokio::test]
async fn commit_batch_failure_preserves_primary_fatal_when_verdict_drop_also_fails() {
    let keys = [flow_key(46001), flow_key(46002), flow_key(46003)];
    let mut mock = MockEbpfBackend::new();
    for (i, &key) in keys.iter().enumerate() {
        seed_pending(&mut mock, key, 92 + i as u32);
    }
    mock.commit_release_fault = true;
    let mut fixture = MultiFixture::new(mock);
    let (l1, id1) = fixture.add_verdict(
        keys[0],
        92,
        HeldVerdict::failure(Instant::now()),
        Instant::now(),
    );
    let (l2, id2) = fixture.add(keys[1], 93, 2, Instant::now());
    let (l3, id3) = fixture.add(keys[2], 94, 3, Instant::now());
    let cell3 = fixture.pending.matching_cell(id3).unwrap();

    let reader = fixture.backend.read().await;
    let ops = async {
        tokio::join!(biased;
            fixture.pending.activate_proxy(id1, &l1, 4, 0),
            fixture.pending.activate_proxy(id2, &l2, 4, 0),
            fixture.pending.activate_direct(id3, l3, 0x1200),
        )
    };
    tokio::pin!(ops);
    assert!(futures::poll!(&mut ops).is_pending());
    tokio::time::sleep(Duration::from_millis(10)).await;
    drop(reader);

    let (r1, r2, r3) = ops.await;
    assert!(matches!(r1, Err(PendingUdpDecisionError::Fatal(_))));
    assert!(matches!(r2, Err(PendingUdpDecisionError::Fatal(_))));
    assert!(matches!(r3, Err(PendingUdpDecisionError::Fatal(_))));
    assert_eq!(
        fixture.fatal.try_recv().unwrap().operation,
        "commit batch",
        "primary commit batch fatal must not be preempted by secondary NF_DROP error"
    );
    assert_eq!(fixture.stats.udp_snapshot().nfqueue.verdict_errors, 1);
    assert_eq!(
        *fixture.sink.lock(),
        vec![TestVerdict::Drop { id: 2 }, TestVerdict::Drop { id: 3 }]
    );
    assert!(matches!(&*cell3.state.lock(), CellState::Dead { .. }));
    fixture.pending.shutdown_commit_pump().await.unwrap();
}
