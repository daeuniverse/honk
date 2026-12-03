use super::*;
use crate::control::ShutdownIntent;

fn shared(workers: u8, budget: &Arc<MemoryBudget>) -> Arc<Shared> {
    Shared::new(workers, 128, 2, budget, Arc::new(AtomicBool::new(false)))
        .unwrap()
        .0
}

#[test]
fn admission_needs_one_member_and_enough_inherited_cpus() {
    let admitted = |workers, queues: &[usize], cpus: u8| {
        admit(workers, queues.iter().copied(), || {
            let mut mask = [0; libc::CPU_SETSIZE as usize / 8];
            mask[3] = cpus;
            Ok(mask)
        })
        .is_ok()
    };
    for w in 1..=4 {
        assert!(admitted(w, &[1, usize::from(w)], 0b10101010));
        if w > 1 {
            assert!(!admitted(w, &[usize::from(w - 1), 1], 0xff));
            assert!(!admitted(w, &[4], (1 << (w - 1)) - 1));
        }
    }
    for w in [0, 5, 8] {
        assert!(!admitted(w, &[8], 0xff));
    }
}

#[test]
fn four_relay_bindings_wait_for_the_last_runtime() {
    let budget = MemoryBudget::new(CAPTURE_MEMORY);
    let workers = shared(4, &budget);
    let shutdown = ShutdownIntent::default();
    let (realm, _owners) = capture_realm(1500, 16, 16, 4, 1, &budget).unwrap();
    let _primary = workers.prepare_relays(&budget).unwrap().unwrap();
    let _secondary: Vec<_> = (1..3)
        .map(|id| workers.start_relay(id).unwrap().unwrap())
        .collect();
    assert!(workers.publish_relays(&realm, &shutdown).is_err());
    assert!(
        !realm
            .owners()
            .iter()
            .any(PacketScope::direct_relay_published)
    );
    let _last = workers.start_relay(3).unwrap().unwrap();
    workers.publish_relays(&realm, &shutdown).unwrap();
    assert!(
        realm
            .owners()
            .iter()
            .all(PacketScope::direct_relay_published)
    );
    futures::executor::block_on(workers.close_and_join_relays());
}

#[test]
fn failed_worker_wake_cannot_skip_later_workers_or_relay_fences() {
    struct FailedWake;
    impl std::task::Wake for FailedWake {
        fn wake(self: Arc<Self>) {
            panic!("failed worker wake");
        }
    }
    let budget = MemoryBudget::new(CAPTURE_MEMORY);
    let workers = shared(2, &budget);
    let _primary = workers.prepare_relays(&budget).unwrap().unwrap();
    let peer = WorkerEpoll::new(&budget, 0).unwrap();
    workers.slots[0]
        .wake
        .register(&std::task::Waker::from(Arc::new(FailedWake)));
    workers.slots[1]
        .wake
        .register(&std::task::Waker::from(peer.wake.clone()));
    workers.failed(0, anyhow::anyhow!("issuer failed"));
    assert!(peer.wake.is_pending());
    for relay in workers.relays.get().unwrap() {
        assert!(futures::FutureExt::now_or_never(relay.fence.join_closed()).is_some());
    }
    assert_eq!(
        workers.check_failure().unwrap_err().to_string(),
        "issuer failed"
    );
}

#[tokio::test]
async fn secondary_startup_failure_interrupts_pending_endpoint_readiness() {
    let workers = shared(2, &MemoryBudget::new(CAPTURE_MEMORY));
    let shutdown = ShutdownIntent::default();
    workers.ready(0);
    let mut startup = std::pin::pin!(wait_capture_startup(
        &workers,
        true,
        &shutdown,
        |_| Poll::Pending,
        |_| Poll::Pending,
    ));
    assert!(futures::poll!(&mut startup).is_pending());
    workers.failed(1, anyhow::anyhow!("secondary socket registration failed"));
    assert_eq!(
        futures::poll!(&mut startup).map(|result| result.unwrap_err().to_string()),
        Poll::Ready("secondary socket registration failed".into())
    );
}

#[tokio::test]
async fn endpoint_readiness_is_consumed_once_while_waiting_for_secondary() {
    let workers = shared(2, &MemoryBudget::new(CAPTURE_MEMORY));
    let shutdown = ShutdownIntent::default();
    workers.ready(0);
    let mut endpoint_ready = Some(());
    let mut startup = std::pin::pin!(wait_capture_startup(
        &workers,
        false,
        &shutdown,
        |_| {
            assert!(
                endpoint_ready.take().is_some(),
                "endpoint readiness consumed twice"
            );
            Poll::Ready(Ok(()))
        },
        |_| Poll::Pending,
    ));
    assert!(futures::poll!(&mut startup).is_pending());
    workers.ready(1);
    assert!(matches!(futures::poll!(&mut startup), Poll::Ready(Ok(()))));
}

#[test]
fn partial_fence_budget_refunds_first_owner_and_publishes_neither() {
    let budget = MemoryBudget::new(CAPTURE_MEMORY);
    let workers = shared(2, &budget);
    let shutdown = ShutdownIntent::default();
    let (realm, _owners) = capture_realm(1500, 16, 16, 2, 1, &budget).unwrap();
    let probe = DirectRelayFence::new(&budget).unwrap();
    let before_drop = budget.used();
    drop(probe);
    let one_fence = before_drop - budget.used();
    let owner = RelayOwner::reserve(&budget).unwrap();
    let before_drop = budget.used();
    drop(owner);
    let one_owner = before_drop - budget.used();
    for available in [one_fence, one_owner] {
        let pressure = budget
            .reserve(budget.limit() - budget.used() - available)
            .unwrap();
        let before = budget.used();
        assert!(workers.prepare_relays(&budget).unwrap().is_none());
        assert_eq!(budget.used(), before);
        workers.publish_relays(&realm, &shutdown).unwrap();
        assert!(workers.relays.get().is_none());
        assert!(
            realm
                .owners()
                .iter()
                .all(|scope| !scope.direct_relay_published())
        );
        drop(pressure);
    }
    let _primary = workers.prepare_relays(&budget).unwrap().unwrap();
    assert!(
        workers.publish_relays(&realm, &shutdown).is_err(),
        "secondary has not registered its runtime"
    );
    assert!(
        realm
            .owners()
            .iter()
            .all(|scope| !scope.direct_relay_published())
    );
}

#[test]
fn shutdown_winning_before_publication_leaves_both_relay_owners_unbound() {
    let budget = MemoryBudget::new(CAPTURE_MEMORY);
    let workers = shared(2, &budget);
    let (realm, _owners) = capture_realm(1500, 16, 16, 2, 1, &budget).unwrap();
    let _primary = workers.prepare_relays(&budget).unwrap().unwrap();
    let _secondary = workers.start_relay(1).unwrap().unwrap();
    workers.ready(1);

    let shutdown = ShutdownIntent::default();
    let _state = workers.lifecycle.lock();
    // A shutdown request can finish while activation still owns the worker status lock.
    shutdown.request();
    let result = workers.publish_relays(&realm, &shutdown);
    assert!(
        !realm
            .owners()
            .iter()
            .any(PacketScope::direct_relay_published),
        "shutdown published relay owners"
    );
    assert_eq!(
        result.unwrap_err().to_string(),
        "shutdown requested before XDP activation"
    );
    assert!(!workers.admission.load(Ordering::Acquire));
}

#[tokio::test]
async fn close_and_activation_orders_keep_capture_closed() {
    let budget = MemoryBudget::new(CAPTURE_MEMORY);
    let plane = crate::control::tests::support::control_plane(Config::default());
    let shutdown = plane.shutdown_intent();
    let pair = capture_scope(1500, 16, 16, &budget).unwrap();
    let id = pair.0.scope();
    let (endpoints, owner) = PacketEndpoints::new(plane, vec![pair], 1).await.unwrap();

    let before = shared(1, &budget);
    before.ready(0);
    before.begin_close();
    assert!(
        before
            .activate(&shutdown, &endpoints, None, std::iter::empty())
            .is_err()
    );
    assert!(!before.admission.load(Ordering::Acquire));

    let late = shared(1, &budget);
    let primary = late.prepare_relays(&budget).unwrap().unwrap();
    late.ready(0);
    let packet = endpoints.realm(id).unwrap();
    let probe = std::iter::once_with(|| {
        late.failed(0, anyhow::anyhow!("failed during final PF check"));
        (packet, 1, true)
    });
    assert!(
        late.activate(&shutdown, &endpoints, Some(DirectProfile::Endpoint), probe)
            .is_err()
    );
    assert!(!late.admission.load(Ordering::Acquire));
    assert!(!packet.owners()[0].direct_relay_published());
    tokio::task::spawn_blocking(move || drop(primary))
        .await
        .unwrap();

    for count in 2..=4 {
        let after = shared(count, &budget);
        let last = usize::from(count - 1);
        for id in 0..last {
            after.ready(id);
        }
        assert!(
            after
                .activate(&shutdown, &endpoints, None, std::iter::empty())
                .is_err()
        );
        assert!(!after.admission.load(Ordering::Acquire));
        after.ready(last);
        let poll = WorkerEpoll::new(&budget, 0).unwrap();
        after.slots[last]
            .wake
            .register(&std::task::Waker::from(Arc::clone(&poll.wake)));
        assert!(!poll.wake.is_pending());
        after
            .activate(&shutdown, &endpoints, None, std::iter::empty())
            .unwrap();
        assert!(after.admission.load(Ordering::Acquire));
        assert!(poll.wake.is_pending());
        // An external backend can close the raw gate after publication. Startup is one-shot.
        after.admission.store(false, Ordering::Release);
        assert!(
            after
                .activate(&shutdown, &endpoints, None, std::iter::empty())
                .is_err()
        );
        assert!(!after.admission.load(Ordering::Acquire));
    }
    let running = shared(1, &budget);
    running.ready(0);
    running
        .activate(&shutdown, &endpoints, None, std::iter::empty())
        .unwrap();
    running.failed(0, anyhow::anyhow!("failed after activation"));
    assert!(!running.admission.load(Ordering::Acquire));

    let requested = shared(1, &budget);
    requested.ready(0);
    shutdown.request();
    assert!(
        requested
            .activate(&shutdown, &endpoints, None, std::iter::empty())
            .is_err()
    );
    assert!(!requested.admission.load(Ordering::Acquire));
    endpoints.close();
    owner.run().await.unwrap();
}

#[tokio::test]
async fn partial_startup_failure_joins_registered_worker() {
    let budget = MemoryBudget::new(CAPTURE_MEMORY);
    let (shared, receivers) = Shared::new(4, 128, 0, &budget, Arc::new(false.into())).unwrap();
    assert!(
        shared
            .placements
            .set(Arc::new(Placements::new(0, &budget).unwrap()))
            .is_ok()
    );
    let plane = crate::control::tests::support::control_plane(Config::default());
    let shutdown = plane.shutdown_intent();
    let pair = capture_scope(1500, 16, 16, &budget).unwrap();
    let (endpoints, supervisor) = PacketEndpoints::new(plane, vec![pair], 1).await.unwrap();
    let polling = AdaptivePoll::new(polling::PollingPublication::new(&Config::default()), None);
    let mut inboxes = receivers.into_iter().skip(1);
    let permit = shared.slots[1].sender.clone().try_reserve_owned().unwrap();
    let (grant, startup) = oneshot::channel();
    let mut workers = vec![
        Worker::start(
            1,
            shared.clone(),
            &mut Vec::new(),
            endpoints.clone(),
            inboxes.next().unwrap(),
            startup,
            polling.participant(),
            budget.clone(),
            shutdown.clone(),
        )
        .unwrap(),
    ];
    let limit = Duration::from_secs(5);
    tokio::time::timeout(
        limit,
        poll_fn(|cx| {
            shared.slots[0].wake.register(cx.waker());
            if shared.lifecycle.lock().owners[1].queues_registered {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }),
    )
    .await
    .unwrap();
    // Worker 2 cannot fund its real epoll; worker 1 has queue registration but no driver grant.
    let (refused, startup) = oneshot::channel();
    workers.push(
        Worker::start(
            2,
            shared.clone(),
            &mut Vec::new(),
            endpoints.clone(),
            inboxes.next().unwrap(),
            startup,
            polling,
            MemoryBudget::new(0),
            shutdown.clone(),
        )
        .unwrap(),
    );
    shared.ready(0);
    let err = tokio::time::timeout(limit, poll_fn(|cx| shared.poll_ready(cx, true)))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        io::Error::from(io::ErrorKind::OutOfMemory).to_string()
    );
    assert!(shared.is_closing());
    assert!(
        shared
            .activate(&shutdown, &endpoints, None, std::iter::empty())
            .is_err()
    );
    drop((grant, refused));
    {
        let mut rollback =
            std::pin::pin!(Worker::stop_and_join(&shared, &mut workers, &mut [], true));
        assert!(
            futures::poll!(rollback.as_mut()).is_pending(),
            "startup rollback returned before worker 1 released its mailbox"
        );
        drop(permit);
        tokio::time::timeout(limit, rollback)
            .await
            .unwrap()
            .unwrap();
    }
    assert!(workers.is_empty());
    assert!(
        shared.lifecycle.lock().owners[1..=2]
            .iter()
            .all(|owner| owner.exited)
    );
    assert!(!shared.admission.load(Ordering::Acquire));
    endpoints.close();
    supervisor.run().await.unwrap();
}

#[test]
fn one_detach_deadline_requires_every_secondary_ack() {
    let budget = MemoryBudget::new(32 << 20);
    for w in [3, 4] {
        let shared = shared(w, &budget);
        let close_start = Instant::now();
        let deadline = close_start + Duration::from_secs(60);
        shared.quiesce(deadline);
        shared.quiesce(deadline + DETACH_BUDGET);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        for id in (1..usize::from(w)).rev() {
            assert_eq!(
                shared.lifecycle.lock().owners[id].drain.deadline(),
                Some(deadline)
            );
            assert!(shared.poll_quiesced(&mut cx).is_pending());
            shared.acknowledge_quiescence(id);
            assert_eq!(shared.unquiesced_workers(), (1..id).collect::<Vec<_>>());
            assert!(!shared.can_kick_outstanding(id));
        }
        assert!(matches!(shared.poll_quiesced(&mut cx), Poll::Ready(Ok(()))));
    }
    let expired = shared(4, &budget);
    let start = Instant::now() - DETACH_BUDGET;
    expired.quiesce(start + DETACH_BUDGET);
    expired.quiesce(Instant::now() + DETACH_BUDGET);
    for id in 1..4 {
        expired.acknowledge_quiescence(id);
        assert!(!expired.can_kick_outstanding(id));
    }
    assert!(
        expired
            .poll_quiesced(&mut Context::from_waker(std::task::Waker::noop()))
            .is_pending()
    );
}

#[test]
fn calibration_binds_all_four_queue_contexts_in_owner_order() {
    let budget = MemoryBudget::new(32 << 20);
    let shared = shared(4, &budget);
    let contexts = ["cpu0-q0", "cpu1-q1", "cpu2-q2", "cpu3-q3"];
    for id in [3, 0, 2] {
        shared.polling_context(id, Ok(contexts[id].into()));
    }
    assert_eq!(
        shared.combined_polling_context(),
        Err("context_unavailable")
    );
    let epolls: Vec<_> = (0..4)
        .map(|_| WorkerEpoll::new(&budget, 0).unwrap())
        .collect();
    for (slot, epoll) in shared.slots.iter().zip(&epolls) {
        slot.wake
            .register(&std::task::Waker::from(epoll.wake.clone()));
    }
    shared.polling_context(1, Ok(contexts[1].into()));
    for (id, epoll) in epolls.iter().enumerate() {
        assert_eq!(epoll.wake.is_pending(), id != 1);
    }
    let original = shared.combined_polling_context().unwrap();
    shared.polling_context(2, Err("offload_query_failed"));
    assert_eq!(
        shared.combined_polling_context(),
        Err("offload_query_failed")
    );
    shared.polling_context(2, Ok(contexts[3].into()));
    shared.polling_context(3, Ok(contexts[2].into()));
    assert_ne!(shared.combined_polling_context().unwrap(), original);
    shared.polling_context(2, Ok(contexts[2].into()));
    shared.polling_context(3, Ok(contexts[3].into()));
    assert_eq!(shared.combined_polling_context().unwrap(), original);
}
