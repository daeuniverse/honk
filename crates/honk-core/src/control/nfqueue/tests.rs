use super::*;

use honk_ebpf_common::{ConnState, NFQUEUE_PENDING_MARK, RoutingMeta};

mod batching;
mod kernel_reclamation;
mod retirement;

fn identity(token: u32, generation: u64) -> PendingUdpIdentity {
    PendingUdpIdentity::new(
        honk_datapath::ScopeId::HOST,
        FlowKey::new(
            "192.0.2.10:40000".parse().unwrap(),
            "198.51.100.20:443".parse().unwrap(),
        ),
        crate::ebpf::UdpFlowOwner::new(token, None).unwrap(),
        generation,
    )
}

fn test_flow_slot() -> OwnedSemaphorePermit {
    Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap()
}

fn retained(token: u32, state: UdpDecisionState, raw: u64) -> ConnState {
    ConnState {
        state: state as u8,
        decision_token: token,
        meta: RoutingMeta { raw },
        ..ConnState::default()
    }
}

#[test]
fn retained_terminal_state_requires_exact_active_direct_encoding() {
    let direct_rule_mark = 0x0000_1200;
    let raw = OutboundIndex::Direct as u64
        | ((direct_rule_mark as u64) << 8)
        | ROUTING_META_FLAG_PUBLISHED
        | ROUTING_META_FLAG_OFFLOAD;
    assert_eq!(
        retained_state(&retained(9, UdpDecisionState::None, raw)),
        RetainedState::ActiveDirect(direct_rule_mark | CLASSIFIED_MARK)
    );
    assert_eq!(
        retained_state(&retained(
            9,
            UdpDecisionState::None,
            raw & !ROUTING_META_FLAG_OFFLOAD,
        )),
        RetainedState::Reject
    );
    assert_eq!(
        retained_state(&retained(
            9,
            UdpDecisionState::None,
            raw | ((NFQUEUE_PENDING_MARK as u64) << 8),
        )),
        RetainedState::Reject
    );
}

#[test]
fn retained_staged_phases_are_not_guessed_from_routing_metadata() {
    assert_eq!(
        retained_state(&retained(7, UdpDecisionState::Pending, u64::MAX)),
        RetainedState::Pending
    );
    assert_eq!(
        retained_state(&retained(7, UdpDecisionState::DirectArmed, 0)),
        RetainedState::DirectArmed
    );
    assert_eq!(
        retained_state(&retained(7, UdpDecisionState::Proxy, 0)),
        RetainedState::Proxy
    );
    assert_eq!(
        retained_state(&retained(7, UdpDecisionState::Block, 0)),
        RetainedState::Block
    );
    assert_eq!(
        retained_state(&retained(7, UdpDecisionState::Preparing, 0)),
        RetainedState::Reject
    );
}

#[test]
fn token_and_generation_both_identify_a_live_cell() {
    let exact = identity(11, 3);
    let cell = FlowCell::terminal(
        exact,
        CellState::Dead {
            expires_at: Instant::now() + TERMINAL_GRACE,
        },
        test_flow_slot(),
    );
    assert_eq!(cell.identity, exact);
    assert_ne!(cell.identity, identity(12, 3));
    assert_ne!(cell.identity, identity(11, 4));
}

#[test]
fn newer_token_supersedes_only_terminal_cell() {
    let now = Instant::now();
    let terminal = FlowCell::terminal(
        identity(11, 3),
        CellState::Dead {
            expires_at: now + TERMINAL_GRACE,
        },
        test_flow_slot(),
    );
    assert!(!terminal_cell_is_stale(&terminal, 11, now));
    assert!(terminal_cell_is_stale(&terminal, 12, now));

    let expired = FlowCell::terminal(
        identity(11, 3),
        CellState::Dead { expires_at: now },
        test_flow_slot(),
    );
    assert!(terminal_cell_is_stale(&expired, 11, now));

    let pending = FlowCell {
        _flow_slot: test_flow_slot(),
        identity: identity(11, 3),
        state: Mutex::new(CellState::Pending {
            started_at: now,
            armed: false,
            cancelling: false,
            verdicts: VecDeque::new(),
        }),
        changed: Notify::new(),
    };
    assert!(!terminal_cell_is_stale(&pending, 12, now));
}

#[test]
fn held_guards_preserve_fifo_without_retaining_payloads() {
    let sink = Arc::new(Mutex::new(Vec::new()));
    let received_at = Instant::now();
    let mut verdicts = VecDeque::new();
    verdicts.push_back(HeldVerdict::test(1, received_at, Arc::clone(&sink)));
    verdicts.push_back(HeldVerdict::test(2, received_at, Arc::clone(&sink)));
    verdicts.push_back(HeldVerdict::test(3, received_at, Arc::clone(&sink)));
    while let Some(mut verdict) = verdicts.pop_front() {
        verdict.guard.accept(CLASSIFIED_MARK).unwrap();
    }
    assert_eq!(
        *sink.lock(),
        vec![
            TestVerdict::Accept {
                id: 1,
                mark: CLASSIFIED_MARK,
            },
            TestVerdict::Accept {
                id: 2,
                mark: CLASSIFIED_MARK,
            },
            TestVerdict::Accept {
                id: 3,
                mark: CLASSIFIED_MARK,
            },
        ]
    );
}

struct DecisionFixture {
    pending: Arc<PendingUdpVerdicts>,
    backend: Arc<RwLock<Box<dyn crate::ebpf::PolicyBackend>>>,
    lease: UdpInitLease,
    identity: PendingUdpIdentity,
    sink: Arc<Mutex<Vec<TestVerdict>>>,
    stats: Arc<StatsManager>,
    fatal: mpsc::Receiver<PendingUdpFatal>,
}

fn pending_fixture(token: u32) -> DecisionFixture {
    pending_fixture_with(token, crate::ebpf::mock::MockEbpfBackend::new())
}

fn pending_fixture_with(
    token: u32,
    mut mock: crate::ebpf::mock::MockEbpfBackend,
) -> DecisionFixture {
    let key = identity(token, 0).key;
    mock.seed_staged_udp_flow(
        &key.tuples(),
        ConnState {
            state: UdpDecisionState::Pending as u8,
            decision_token: token,
            meta: RoutingMeta {
                raw: ROUTING_META_FLAG_PUBLISHED,
            },
            ..ConnState::default()
        },
    );
    staged_decision_fixture(token, mock)
}

fn staged_decision_fixture(
    token: u32,
    mock: crate::ebpf::mock::MockEbpfBackend,
) -> DecisionFixture {
    let key = identity(token, 0).key;
    let backend: Arc<RwLock<Box<dyn crate::ebpf::PolicyBackend>>> =
        Arc::new(RwLock::new(Box::new(mock)));
    let endpoints = Arc::new(UdpEndpointPool::new());
    let stats = Arc::new(StatsManager::new());
    let (pending, fatal) = PendingUdpVerdicts::new(
        Arc::clone(&backend),
        Arc::clone(&endpoints),
        Arc::clone(&stats),
    );
    pending.open_admission();
    let lease = match endpoints.reserve_owned_or_enqueue(
        honk_datapath::ScopeId::HOST,
        key.client,
        key.destination,
        bytes::Bytes::from_static(b"first"),
        token,
        None,
        Arc::new(tokio::sync::Semaphore::new(1))
            .try_acquire_owned()
            .unwrap(),
        &stats,
    ) {
        EndpointReservation::Initializing(lease) => lease,
        _ => panic!("pending fixture must initialize"),
    };
    let identity = PendingUdpVerdicts::identity_for_lease(&lease);
    let sink = Arc::new(Mutex::new(Vec::new()));
    pending.cells.insert(
        key,
        Arc::new(FlowCell::pending(
            identity,
            Instant::now(),
            HeldVerdict::test(1, Instant::now(), Arc::clone(&sink)),
            Arc::clone(&pending.flow_slots).try_acquire_owned().unwrap(),
        )),
    );
    stats.increment_udp_nfqueue_active_flows();
    DecisionFixture {
        pending: Arc::new(pending),
        backend,
        lease,
        identity,
        sink,
        stats,
        fatal,
    }
}

#[tokio::test]
async fn foreign_scope_cannot_cancel_a_host_pending_decision() {
    let fixture = pending_fixture(51);
    let mut foreign = fixture.identity;
    foreign.scope = honk_datapath::ScopeId::allocate().unwrap();
    assert!(matches!(
        fixture.pending.cancel(foreign).await,
        Err(PendingUdpDecisionError::StaleIdentity)
    ));
    assert!(fixture.lease.still_initializing());
    assert!(fixture.sink.lock().is_empty());
    fixture.pending.cancel(fixture.identity).await.unwrap();
    assert!(!fixture.lease.still_initializing());
    assert_eq!(*fixture.sink.lock(), vec![TestVerdict::Drop { id: 1 }]);
}

#[test]
fn armed_direct_follower_queues_without_slow_or_endpoint_admission() {
    let fixture = pending_fixture(20);
    let cell = Arc::clone(
        fixture
            .pending
            .cells
            .get(&fixture.identity.key)
            .unwrap()
            .value(),
    );
    {
        let mut state = cell.state.lock();
        let CellState::Pending { armed, .. } = &mut *state else {
            panic!("fixture cell must be pending");
        };
        *armed = true;
    }

    let result = fixture.pending.ingest_existing(
        Arc::clone(&cell),
        fixture.identity.owner.token,
        bytes::Bytes::from_static(b"discarded armed payload"),
        HeldVerdict::test(2, Instant::now(), Arc::clone(&fixture.sink)),
        None,
    );

    assert!(matches!(result, NfqueueIngest::Queued));
    assert!(fixture.sink.lock().is_empty());
    let state = cell.state.lock();
    let CellState::Pending { verdicts, .. } = &*state else {
        panic!("armed cell must remain pending until activation");
    };
    assert_eq!(verdicts.len(), 2);
}

#[test]
fn armed_direct_verdicts_are_bounded_per_flow() {
    let fixture = pending_fixture(39);
    let cell = Arc::clone(
        fixture
            .pending
            .cells
            .get(&fixture.identity.key)
            .unwrap()
            .value(),
    );
    {
        let mut state = cell.state.lock();
        let CellState::Pending {
            armed, verdicts, ..
        } = &mut *state
        else {
            panic!("fixture cell must be pending");
        };
        *armed = true;
        for id in 2..=MAX_HELD_VERDICTS_PER_FLOW as u64 {
            verdicts.push_back(HeldVerdict::test(
                id,
                Instant::now(),
                Arc::clone(&fixture.sink),
            ));
        }
    }

    let result = fixture.pending.ingest_existing(
        Arc::clone(&cell),
        fixture.identity.owner.token,
        bytes::Bytes::from_static(b"bounded armed payload"),
        HeldVerdict::test(
            MAX_HELD_VERDICTS_PER_FLOW as u64 + 1,
            Instant::now(),
            Arc::clone(&fixture.sink),
        ),
        None,
    );

    assert!(matches!(result, NfqueueIngest::Dropped));
    assert_eq!(
        *fixture.sink.lock(),
        vec![TestVerdict::Drop {
            id: MAX_HELD_VERDICTS_PER_FLOW as u64 + 1,
        }]
    );
    let state = cell.state.lock();
    let CellState::Pending { verdicts, .. } = &*state else {
        panic!("armed cell must remain pending");
    };
    assert_eq!(verdicts.len(), MAX_HELD_VERDICTS_PER_FLOW);
    assert_eq!(fixture.stats.udp_snapshot().nfqueue.correlator_full, 1);
}

#[tokio::test]
async fn correlator_flow_slots_fail_closed_at_the_hard_cap() {
    let token = 40;
    let key = identity(token, 0).key;
    let mut mock = crate::ebpf::mock::MockEbpfBackend::new();
    mock.seed_staged_udp_flow(
        &key.tuples(),
        ConnState {
            state: UdpDecisionState::Pending as u8,
            decision_token: token,
            ..ConnState::default()
        },
    );
    let backend: Arc<RwLock<Box<dyn crate::ebpf::PolicyBackend>>> =
        Arc::new(RwLock::new(Box::new(mock)));
    let stats = Arc::new(StatsManager::new());
    let (pending, _fatal) = PendingUdpVerdicts::new(
        backend,
        Arc::new(UdpEndpointPool::new()),
        Arc::clone(&stats),
    );
    pending.open_admission();
    let _all_slots = Arc::clone(&pending.flow_slots)
        .try_acquire_many_owned(MAX_CORRELATOR_FLOWS as u32)
        .unwrap();
    let sink = Arc::new(Mutex::new(Vec::new()));
    let received_at = Instant::now();
    let packet = QueuedPacket {
        tuple: honk_nfqueue::UdpTuple {
            client: key.client,
            destination: key.destination,
        },
        payload: bytes::Bytes::from_static(b"over capacity"),
        mark: honk_ebpf_common::pack_nfqueue_mark(token).unwrap(),
        priority: None,
        received_at,
    };

    let result = pending
        .ingest_held_wait(
            packet,
            HeldVerdict::test(1, received_at, Arc::clone(&sink)),
            Some(test_flow_slot()),
        )
        .await;

    assert!(matches!(result, NfqueueIngest::Dropped));
    assert_eq!(*sink.lock(), vec![TestVerdict::Drop { id: 1 }]);
    assert_eq!(stats.udp_snapshot().nfqueue.correlator_full, 1);
    assert!(
        pending
            .scheduled_cleanups
            .lock()
            .contains(&CleanupRequest::Token {
                key,
                decision_token: token,
            })
    );
}

#[tokio::test]
async fn armed_direct_activates_atomically_under_competing_backend_writer() {
    let mut mock = crate::ebpf::mock::MockEbpfBackend::new();
    let trace = Arc::clone(&mock.commit_trace);
    let key = identity(26, 0).key;
    mock.seed_staged_udp_flow(
        &key.tuples(),
        ConnState {
            state: UdpDecisionState::Pending as u8,
            decision_token: 26,
            meta: RoutingMeta {
                raw: ROUTING_META_FLAG_PUBLISHED,
            },
            ..ConnState::default()
        },
    );
    let DecisionFixture {
        pending,
        backend,
        lease,
        identity,
        sink,
        mut fatal,
        ..
    } = staged_decision_fixture(26, mock);
    let initial_reader =
        tokio::sync::RwLockReadGuard::map(backend.read().await, |backend| backend.tc().unwrap());
    let activation_pending = Arc::clone(&pending);
    let activation = tokio::spawn(async move {
        activation_pending
            .activate_direct(identity, lease, 0x1200)
            .await
    });
    tokio::time::sleep(Duration::from_millis(10)).await;

    let blocked_backend = Arc::clone(&backend);
    let (blocked_tx, blocked_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel();
    let blocker = tokio::spawn(async move {
        let guard = blocked_backend.write().await;
        let state = guard
            .tc()
            .unwrap()
            .conn_state_lookup(&identity.tuples())
            .unwrap()
            .unwrap();
        let _ = blocked_tx.send(state);
        let _ = release_rx.await;
    });
    tokio::time::sleep(Duration::from_millis(10)).await;
    drop(initial_reader);

    let observed = tokio::time::timeout(Duration::from_secs(1), blocked_rx)
        .await
        .expect("competing writer must acquire after atomic direct activation")
        .expect("competing writer snapshot");
    let raw = unsafe { observed.meta.raw };
    assert_eq!(
        observed.state,
        UdpDecisionState::None as u8,
        "competing writer must not interleave between ArmDirect and ActivateDirect"
    );
    assert_ne!(raw & ROUTING_META_FLAG_OFFLOAD, 0);
    assert_eq!(
        *sink.lock(),
        vec![TestVerdict::Accept {
            id: 1,
            mark: CLASSIFIED_MARK | 0x1200,
        }]
    );
    assert_eq!(
        *trace.lock(),
        vec![
            (26, UdpDecisionTransition::ArmDirect(0x1200)),
            (26, UdpDecisionTransition::ActivateDirect(0x1200)),
        ]
    );

    let _ = release_tx.send(());
    blocker.await.expect("competing writer task");
    activation
        .await
        .expect("activation task")
        .expect("atomic direct activation must succeed");
    assert!(matches!(
        fatal.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    pending.shutdown_commit_pump().await.unwrap();
}

#[tokio::test]
async fn wait_empty_includes_cleanup_blocked_on_backend() {
    let identity = identity(27, 0);
    let mut mock = crate::ebpf::mock::MockEbpfBackend::new();
    mock.seed_staged_udp_flow(
        &identity.tuples(),
        retained(27, UdpDecisionState::Pending, 0),
    );
    let backend: Arc<RwLock<Box<dyn crate::ebpf::PolicyBackend>>> =
        Arc::new(RwLock::new(Box::new(mock)));
    let (pending, _fatal) = PendingUdpVerdicts::new(
        Arc::clone(&backend),
        Arc::new(UdpEndpointPool::new()),
        Arc::new(StatsManager::new()),
    );
    let pending = Arc::new(pending);
    pending.schedule_cleanup(CleanupRequest::Token {
        key: identity.key,
        decision_token: identity.owner.token,
    });

    let backend_guard = backend.write().await;
    tokio::time::timeout(
        Duration::from_millis(20),
        pending.drain_scheduled_cleanups(),
    )
    .await
    .expect("contended cleanup must defer without blocking");
    assert!(
        tokio::time::timeout(Duration::from_millis(20), pending.wait_empty())
            .await
            .is_err(),
        "a deferred token abort must keep the generation drain non-empty"
    );
    drop(backend_guard);
    pending.drain_scheduled_cleanups().await;
    tokio::time::timeout(Duration::from_secs(1), pending.wait_empty())
        .await
        .expect("completed token abort must release the generation drain");
    assert!(
        backend
            .read()
            .await
            .tc()
            .unwrap()
            .conn_state_lookup(&identity.tuples())
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn deferred_token_cleanup_does_not_stall_hold_watchdog() {
    let fixture = pending_fixture(29);
    {
        let cell = fixture.pending.cells.get(&fixture.identity.key).unwrap();
        let mut state = cell.state.lock();
        let CellState::Pending { started_at, .. } = &mut *state else {
            panic!("fixture cell must be pending");
        };
        *started_at = Instant::now() - HARD_HOLD_TIMEOUT;
    }
    fixture.pending.schedule_cleanup(CleanupRequest::Token {
        key: fixture.identity.key,
        decision_token: 30,
    });
    let _writer = fixture.backend.write().await;

    tokio::time::timeout(Duration::from_millis(20), fixture.pending.watchdog_tick())
        .await
        .expect("contended token cleanup must not stall the hold watchdog");

    assert_eq!(*fixture.sink.lock(), vec![TestVerdict::Drop { id: 1 }]);
}

#[tokio::test]
async fn direct_arms_accepts_fifo_then_activates_without_copying_payload() {
    let mut fixture = pending_fixture(21);
    {
        let cell = fixture.pending.cells.get(&fixture.identity.key).unwrap();
        let mut state = cell.state.lock();
        let CellState::Pending { verdicts, .. } = &mut *state else {
            panic!("fixture cell must be pending");
        };
        verdicts.push_back(HeldVerdict::test(
            2,
            Instant::now(),
            Arc::clone(&fixture.sink),
        ));
    }

    fixture
        .pending
        .activate_direct(fixture.identity, fixture.lease, 0x1200)
        .await
        .unwrap();

    assert_eq!(
        *fixture.sink.lock(),
        vec![
            TestVerdict::Accept {
                id: 1,
                mark: CLASSIFIED_MARK | 0x1200,
            },
            TestVerdict::Accept {
                id: 2,
                mark: CLASSIFIED_MARK | 0x1200,
            },
        ]
    );
    let state = fixture
        .backend
        .read()
        .await
        .tc()
        .unwrap()
        .conn_state_lookup(&fixture.identity.tuples())
        .unwrap()
        .unwrap();
    let raw = unsafe { state.meta.raw };
    assert_eq!(state.state, UdpDecisionState::None as u8);
    assert_eq!(state.decision_token, fixture.identity.owner.token);
    assert_eq!(raw & 0xff, OutboundIndex::Direct as u64);
    assert_eq!(((raw >> 8) & u32::MAX as u64) as u32, 0x1200);
    assert_ne!(raw & ROUTING_META_FLAG_OFFLOAD, 0);
    assert_eq!(fixture.stats.udp_snapshot().nfqueue.direct_accepted, 2);
    assert!(matches!(
        fixture.fatal.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn proxy_commits_before_dropping_original_and_retains_copied_payload() {
    let mut fixture = pending_fixture(22);
    fixture
        .pending
        .activate_proxy(fixture.identity, &fixture.lease, 4, 0x3400)
        .await
        .unwrap();

    assert_eq!(*fixture.sink.lock(), vec![TestVerdict::Drop { id: 1 }]);
    assert_eq!(
        fixture.lease.first_payload(),
        bytes::Bytes::from_static(b"first")
    );
    let state = fixture
        .backend
        .read()
        .await
        .tc()
        .unwrap()
        .conn_state_lookup(&fixture.identity.tuples())
        .unwrap()
        .unwrap();
    let raw = unsafe { state.meta.raw };
    assert_eq!(state.state, UdpDecisionState::Proxy as u8);
    assert_eq!(state.decision_token, fixture.identity.owner.token);
    assert_eq!(raw & 0xff, 4);
    assert_eq!(((raw >> 8) & u32::MAX as u64) as u32, 0x3400);
    assert_eq!(raw & ROUTING_META_FLAG_OFFLOAD, 0);
    let snapshot = fixture.stats.udp_snapshot();
    assert_eq!(snapshot.nfqueue.proxy_copied, 1);
    assert_eq!(snapshot.nfqueue.proxy_dropped, 1);
    assert!(matches!(
        fixture.fatal.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn block_commits_then_drops_original_and_retires_initializer() {
    let mut fixture = pending_fixture(23);
    fixture
        .pending
        .block(fixture.identity, fixture.lease)
        .await
        .unwrap();

    assert_eq!(*fixture.sink.lock(), vec![TestVerdict::Drop { id: 1 }]);
    let state = fixture
        .backend
        .read()
        .await
        .tc()
        .unwrap()
        .conn_state_lookup(&fixture.identity.tuples())
        .unwrap()
        .unwrap();
    let raw = unsafe { state.meta.raw };
    assert_eq!(state.state, UdpDecisionState::Block as u8);
    assert_eq!(state.decision_token, fixture.identity.owner.token);
    assert_eq!(raw & 0xff, OutboundIndex::Block as u64);
    assert_eq!(fixture.stats.udp_snapshot().nfqueue.block, 1);
    assert!(matches!(
        fixture.fatal.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}

#[tokio::test]
async fn close_admission_waits_for_inflight_ingest_publication() {
    let gate = Arc::new(AdmissionGate::new());
    gate.open();
    let in_flight = gate.try_enter().unwrap();
    let closing_gate = Arc::clone(&gate);
    let close = tokio::spawn(async move {
        closing_gate.close_and_wait().await;
    });

    while gate.state.lock().open {
        tokio::task::yield_now().await;
    }
    assert!(!close.is_finished());
    drop(in_flight);
    tokio::time::timeout(Duration::from_secs(1), close)
        .await
        .unwrap()
        .unwrap();
    assert!(gate.try_enter().is_none());
}

#[tokio::test]
async fn backend_write_lock_cannot_extend_packet_hold_deadline() {
    let token = 25;
    let key = identity(token, 0).key;
    let mut mock = crate::ebpf::mock::MockEbpfBackend::new();
    mock.seed_staged_udp_flow(
        &key.tuples(),
        ConnState {
            state: UdpDecisionState::Pending as u8,
            decision_token: token,
            ..ConnState::default()
        },
    );
    let backend: Arc<RwLock<Box<dyn crate::ebpf::PolicyBackend>>> =
        Arc::new(RwLock::new(Box::new(mock)));
    let stats = Arc::new(StatsManager::new());
    let (pending, _fatal) = PendingUdpVerdicts::new(
        Arc::clone(&backend),
        Arc::new(UdpEndpointPool::new()),
        Arc::clone(&stats),
    );
    pending.open_admission();
    let pending = Arc::new(pending);
    let sink = Arc::new(Mutex::new(Vec::new()));
    let received_at = Instant::now();
    let packet = QueuedPacket {
        tuple: honk_nfqueue::UdpTuple {
            client: key.client,
            destination: key.destination,
        },
        payload: bytes::Bytes::from_static(b"held"),
        mark: honk_ebpf_common::pack_nfqueue_mark(token).unwrap(),
        priority: None,
        received_at,
    };
    let writer = backend.write().await;

    let task = tokio::spawn({
        let pending = Arc::clone(&pending);
        let sink = Arc::clone(&sink);
        async move {
            pending
                .ingest_held_wait(packet, HeldVerdict::test(1, received_at, sink), None)
                .await
        }
    });

    let result = tokio::time::timeout(HARD_HOLD_TIMEOUT + Duration::from_secs(1), task)
        .await
        .expect("ingest must resolve at its absolute hold deadline")
        .unwrap();
    assert!(matches!(result, NfqueueIngest::Dropped));
    assert_eq!(*sink.lock(), vec![TestVerdict::Drop { id: 1 }]);
    let snapshot = stats.udp_snapshot();
    assert_eq!(snapshot.nfqueue.received, 1);
    assert_eq!(snapshot.nfqueue.cancel, 1);
    assert_eq!(snapshot.nfqueue.receipt_to_verdict_latency.count, 1);
    drop(writer);
}

#[tokio::test]
async fn active_direct_follower_does_not_wait_for_backend() {
    let fixture = pending_fixture(28);
    {
        let cell = fixture.pending.cells.get(&fixture.identity.key).unwrap();
        *cell.state.lock() = CellState::ActiveDirect {
            expires_at: Instant::now() + TERMINAL_GRACE,
            final_mark: CLASSIFIED_MARK | 0x1200,
        };
    }
    fixture.sink.lock().clear();
    let received_at = Instant::now() - HARD_HOLD_TIMEOUT + Duration::from_millis(50);
    let packet = QueuedPacket {
        tuple: honk_nfqueue::UdpTuple {
            client: fixture.identity.client(),
            destination: fixture.identity.destination(),
        },
        payload: bytes::Bytes::from_static(b"direct follower"),
        mark: honk_ebpf_common::pack_nfqueue_mark(fixture.identity.owner.token).unwrap(),
        priority: None,
        received_at,
    };
    let _writer = fixture.backend.write().await;

    let result = tokio::time::timeout(
        Duration::from_millis(20),
        fixture.pending.ingest_held_wait(
            packet,
            HeldVerdict::test(2, received_at, Arc::clone(&fixture.sink)),
            None,
        ),
    )
    .await
    .expect("known direct flow must bypass backend lookup");

    assert!(matches!(result, NfqueueIngest::Queued));
    assert_eq!(
        *fixture.sink.lock(),
        vec![TestVerdict::Accept {
            id: 2,
            mark: CLASSIFIED_MARK | 0x1200,
        }]
    );
}

#[tokio::test]
async fn rejected_dns_carrier_never_aborts_an_ordinary_token_incarnation() {
    let route = UdpDnsRoute::new(OutboundIndex::ControlPlaneRouting as u8, 1).unwrap();
    let mark = route.to_nfqueue_mark();
    let token = extract_nfqueue_token(mark).unwrap();
    let client = "192.0.2.10:40000".parse().unwrap();
    let dns = FlowKey::new(client, "198.51.100.20:53".parse().unwrap());
    let ordinary = FlowKey::new(client, "198.51.100.20:443".parse().unwrap());
    let mut mock = crate::ebpf::mock::MockEbpfBackend::new();
    for key in [dns, ordinary] {
        mock.seed_staged_udp_flow(
            &key.tuples(),
            ConnState {
                state: UdpDecisionState::Pending as u8,
                decision_token: token,
                ..ConnState::default()
            },
        );
    }
    let backend: Arc<RwLock<Box<dyn crate::ebpf::PolicyBackend>>> =
        Arc::new(RwLock::new(Box::new(mock)));
    let (pending, mut fatal) = PendingUdpVerdicts::new(
        Arc::clone(&backend),
        Arc::new(UdpEndpointPool::new()),
        Arc::new(StatsManager::new()),
    );
    let sink = Arc::new(Mutex::new(Vec::new()));
    for (id, key) in [(1, dns), (2, ordinary)] {
        pending.reject_held_packet(
            UdpTuple {
                client: key.client,
                destination: key.destination,
            },
            mark,
            HeldVerdict::test(id, Instant::now(), Arc::clone(&sink)),
            DropOutcome::Other,
        );
    }
    pending.drain_scheduled_cleanups().await;
    let backend =
        tokio::sync::RwLockReadGuard::map(backend.read().await, |backend| backend.tc().unwrap());
    assert_eq!(
        backend
            .conn_state_lookup(&dns.tuples())
            .unwrap()
            .unwrap()
            .decision_token,
        token,
        "DNS rejection must not reinterpret its route carrier as a cleanup token"
    );
    assert!(
        backend
            .conn_state_lookup(&ordinary.tuples())
            .unwrap()
            .is_none(),
        "known rejected ordinary packets still retire their exact pending token"
    );
    assert_eq!(
        *sink.lock(),
        vec![TestVerdict::Drop { id: 1 }, TestVerdict::Drop { id: 2 }]
    );
    assert!(matches!(
        fatal.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}
#[tokio::test]
async fn transition_write_lock_respects_original_packet_deadline() {
    let fixture = pending_fixture(26);
    {
        let cell = fixture.pending.cells.get(&fixture.identity.key).unwrap();
        let mut state = cell.state.lock();
        let CellState::Pending { started_at, .. } = &mut *state else {
            panic!("fixture cell must be pending");
        };
        *started_at = Instant::now() - HARD_HOLD_TIMEOUT + Duration::from_millis(50);
    }
    let writer = fixture.backend.write().await;
    let started = Instant::now();
    let result = fixture
        .pending
        .activate_proxy(fixture.identity, &fixture.lease, 4, 0x3400)
        .await;
    assert!(matches!(
        result,
        Err(PendingUdpDecisionError::StaleIdentity)
    ));
    assert!(started.elapsed() < Duration::from_millis(500));
    assert_eq!(*fixture.sink.lock(), vec![TestVerdict::Drop { id: 1 }]);
    assert_eq!(fixture.stats.udp_snapshot().nfqueue.cancel, 1);
    drop(writer);
}

#[test]
fn fixed_deadlines_match_the_held_packet_contract() {
    assert_eq!(TERMINAL_GRACE, Duration::from_millis(500));
    assert_eq!(WATCHDOG_INTERVAL, Duration::from_millis(100));
    assert_eq!(HARD_HOLD_TIMEOUT, Duration::from_secs(3));
}

#[tokio::test]
async fn verification_udp_debug_staged_reports_only_committed_verdicts() -> anyhow::Result<()> {
    use crate::control::tests::support::{UdpDecisionLog, bytes_of, control_plane};
    for (outbound, fail) in [
        (OutboundIndex::Block, false),
        (OutboundIndex::Direct, false),
        (OutboundIndex::Block, true),
    ] {
        let token = 91;
        let key = identity(token, 0).tuples();
        let mut mock = crate::ebpf::mock::MockEbpfBackend::new();
        mock.seed_staged_udp_flow(
            &key,
            retained(
                token,
                UdpDecisionState::Pending,
                ROUTING_META_FLAG_PUBLISHED,
            ),
        );
        {
            let key: &[u8; 40] = bytes_of(&key).try_into().unwrap();
            let mut map = mock.routing_handoffs.lock();
            let entry = map.get_mut(key).unwrap();
            entry.result.outbound = outbound as u8;
            entry.result.dscp = 42;
        }
        mock.commit_barrier_fault = fail;
        let DecisionFixture {
            pending,
            backend,
            lease,
            sink,
            stats,
            mut fatal,
            ..
        } = staged_decision_fixture(token, mock);
        let mut config = honk_config::Config::default();
        config.global.dial_mode = "ip".into();
        let mut handle = control_plane(config).spawn_handle();
        handle.tc_kernel = Some(crate::control::tc_kernel::TcKernelController::for_test(
            backend.clone(),
        ));
        handle.ebpf = backend;
        handle.udp_pool = pending.endpoints.clone();
        handle.stats = stats;
        handle.pending_udp_verdicts = Some(pending);
        let (log, _guard) = UdpDecisionLog::capture();
        let result = handle.serve_udp_connection(lease).await;
        if fail {
            // Dropping the uncommitted lease can wake cancellation before the error reply.
            let fault = fatal.try_recv()?;
            assert_eq!(fault.operation, "commit batch");
            assert_eq!(fault.detail, "injected UDP commit barrier failure");
            let nfqueue = handle.stats.udp_snapshot().nfqueue;
            assert_eq!((nfqueue.cancel, nfqueue.block), (1, 0));
        } else {
            result?;
        }
        assert!(matches!(
            fatal.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        let block = log.matching("UDP blocked:");
        let pass = log.matching("UDP offloaded to eBPF:");
        assert_eq!(
            block.len(),
            usize::from(!fail && matches!(outbound, OutboundIndex::Block))
        );
        assert_eq!(
            pass.len(),
            usize::from(!fail && matches!(outbound, OutboundIndex::Direct))
        );
        for row in block.iter().chain(&pass) {
            assert_eq!(row["dscp"], "Some(42)");
            assert_eq!(row["domain_verification"], "not_required");
        }
        assert!(log.matching("UDP connection:").is_empty());
        let verdict = if matches!(outbound, OutboundIndex::Direct) {
            TestVerdict::Accept {
                id: 1,
                mark: CLASSIFIED_MARK,
            }
        } else {
            TestVerdict::Drop { id: 1 }
        };
        assert_eq!(*sink.lock(), [verdict]);
        assert!(handle.udp_pool.shutdown().await.joined);
    }
    Ok(())
}

#[test]
fn nfqueue_runtime_fatal_pending_formats_without_duplication() {
    let fatal = crate::control::nfqueue_runtime::NfqueueRuntimeFatal::Pending(
        PendingUdpFatal::new("activate direct", "backend rejected armed transition"),
    );
    let error = anyhow::Error::new(fatal);
    let expected = "UDP NFQUEUE activate direct failed: backend rejected armed transition";
    assert_eq!(format!("{error}"), expected);
    assert_eq!(format!("{error:#}"), expected);
}

#[tokio::test]
async fn notify_waiters_registration_never_misses_synchronous_transitions() {
    let fixture = pending_fixture(61);
    let cell = fixture.pending.matching_cell(fixture.identity).unwrap();
    {
        let mut state = cell.state.lock();
        let CellState::Pending { armed, .. } = &mut *state else {
            panic!("pending");
        };
        *armed = true;
    }
    let mut waiting_armed = Box::pin(fixture.pending.wait_armed(&cell));
    assert!(futures::poll!(&mut waiting_armed).is_pending());
    *cell.state.lock() = CellState::dead();
    cell.changed.notify_waiters();
    tokio::time::timeout(Duration::from_millis(100), waiting_armed)
        .await
        .expect("wait_armed must not lose wakeup fired immediately after first poll");

    let gate = AdmissionGate::new();
    gate.open();
    let ticket = gate.try_enter().unwrap();
    let mut closing = Box::pin(gate.close_and_wait());
    assert!(futures::poll!(&mut closing).is_pending());
    drop(ticket);
    tokio::time::timeout(Duration::from_millis(100), closing)
        .await
        .expect("close_and_wait must not lose wakeup fired immediately after first poll");

    let mut waiting_empty = Box::pin(fixture.pending.wait_empty());
    assert!(futures::poll!(&mut waiting_empty).is_pending());
    assert!(fixture.pending.remove_cell_now(fixture.identity.key, &cell));
    tokio::time::timeout(Duration::from_millis(100), waiting_empty)
        .await
        .expect("wait_empty must not lose wakeup fired immediately after first poll");
}
