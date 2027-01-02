use super::*;
/// v2 (pool-owned dial): cancelling a caller never stops the shared
/// dial — the waiter still receives the session the pool task
/// establishes, and no second dial is stamped (single-flight).
#[tokio::test(start_paused = true)]
async fn caller_cancel_does_not_stop_shared_dial() {
    let pool = Arc::new(pool(SessionPoolConfig::default()));
    let (tx, rx) = tokio::sync::oneshot::channel::<Arc<TestSession>>();
    let events = Arc::new(Mutex::new(Vec::new()));
    let observer = {
        use crate::runtime::flow_observation::{FlowContext, FlowObserver};
        let events = Arc::clone(&events);
        FlowObserver::new(
            FlowContext {
                flow_id: uuid::Uuid::new_v4(),
                generation: 1,
                attempt_id: None,
                lookup_id: None,
                dns_purpose: "proxy_server",
            },
            Arc::new(move |_, event| events.lock().push(event)),
        )
    };
    let p1 = Arc::clone(&pool);
    let leader = tokio::spawn(async move {
        let dial = p1.offer(move || async move {
            let s: anyhow::Result<Arc<TestSession>> = Ok(rx.await.expect("trigger"));
            s
        });
        let dial = observer.scope(dial);
        dial.await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    leader.abort();
    let _ = leader.await;
    assert!(matches!(
        events.lock().as_slice(),
        [crate::runtime::flow_observation::FlowEvent::Gap(
            crate::runtime::flow_observation::GapReason::SharedDialContinuesAfterWaiter
        )]
    ));
    let dials = Arc::new(AtomicUsize::new(0));
    let d = Arc::clone(&dials);
    let p2 = Arc::clone(&pool);
    let waiter = tokio::spawn(async move {
        p2.offer(move || async move {
            d.fetch_add(1, Ordering::Relaxed);
            Ok(TestSession::new())
        })
        .await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        dials.load(Ordering::Relaxed),
        0,
        "single-flight: the shared dial keeps running, no second dial"
    );
    tx.send(TestSession::new()).unwrap();
    let session = tokio::time::timeout(Duration::from_secs(5), waiter)
        .await
        .expect("waiter stuck behind the shared dial")
        .unwrap()
        .unwrap();
    assert!(!session.is_closed());
    assert!(pool.pool.lock().dial_done.is_none());
    assert_eq!(pool.pool.lock().dial_failures, 0);
}

#[tokio::test]
async fn shared_physical_setup_survives_creator_cancellation_without_reparenting() {
    use crate::runtime::flow_observation::{FlowContext, FlowEvent, FlowObserver};
    let events = Arc::new(Mutex::new(Vec::new()));
    let observe = |flow_id| {
        let events = Arc::clone(&events);
        FlowObserver::new(
            FlowContext {
                flow_id,
                generation: 1,
                attempt_id: Some(uuid::Uuid::new_v4()),
                lookup_id: None,
                dns_purpose: "proxy_server",
            },
            Arc::new(move |context, event| events.lock().push((context, event))),
        )
    };
    let creator_id = uuid::Uuid::new_v4();
    let joiner_id = uuid::Uuid::new_v4();
    let creator = observe(creator_id);
    let joiner = observe(joiner_id);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let pool = Arc::new(pool(SessionPoolConfig::default()));
    let (release, blocked) = tokio::sync::oneshot::channel();
    let (connected, established) = tokio::sync::oneshot::channel();
    let leader_pool = Arc::clone(&pool);
    let leader = tokio::spawn(async move {
        creator
            .scope(leader_pool.offer(move || async move {
                let _transport =
                    crate::util::connect_outbound(&address, Duration::from_secs(2)).await?;
                connected.send(()).unwrap();
                blocked.await.unwrap();
                Ok(TestSession::new())
            }))
            .await
    });
    let (_peer, _) = listener.accept().await.unwrap();
    established.await.unwrap();
    leader.abort();
    let _ = leader.await;
    let mut waiter =
        Box::pin(joiner.scope(pool.offer(|| async {
            unreachable!("joiner must not create another physical transport")
        })));
    assert!(futures_util::poll!(waiter.as_mut()).is_pending());
    release.send(()).unwrap();
    waiter.await.unwrap();
    let events = events.lock();
    let physical: Vec<_> = events
        .iter()
        .filter_map(|(context, event)| match event {
            FlowEvent::Transport {
                attempt_id, status, ..
            } => Some((context, *attempt_id, status.as_str())),
            _ => None,
        })
        .collect();
    assert_eq!(physical.len(), 2);
    assert_eq!((physical[0].2, physical[1].2), ("started", "succeeded"));
    assert_eq!(physical[0].1, physical[1].1);
    assert!(
        physical
            .iter()
            .all(|(context, _, _)| context.flow_id == creator_id)
    );
    assert!(events.iter().any(|(context, event)| {
        context.flow_id == creator_id
            && matches!(
                event,
                FlowEvent::Gap(
                    crate::runtime::flow_observation::GapReason::SharedDialContinuesAfterWaiter
                )
            )
    }));
    assert!(
        !events
            .iter()
            .any(|(context, _)| context.flow_id == joiner_id)
    );
    drop(events);
    pool.shutdown();
}

#[tokio::test(start_paused = true)]
async fn shared_dial_waiters_preserve_typed_capacity_rejection() {
    let pool = Arc::new(pool(SessionPoolConfig::default()));
    let (release, blocked) = tokio::sync::oneshot::channel();
    let leader_pool = Arc::clone(&pool);
    let leader = tokio::spawn(async move {
        leader_pool
            .offer(move || async move {
                blocked.await.unwrap();
                Err(anyhow::Error::new(crate::proxy::PacketRejection::Capacity))
            })
            .await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let waiter_pool = Arc::clone(&pool);
    let waiter = tokio::spawn(async move {
        waiter_pool
            .offer(|| async { unreachable!("waiter must share the in-flight dial") })
            .await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    release.send(()).unwrap();

    for result in [leader.await.unwrap(), waiter.await.unwrap()] {
        let error = result.unwrap_err();
        assert!(error.chain().any(|cause| matches!(
            cause.downcast_ref::<crate::proxy::PacketRejection>(),
            Some(crate::proxy::PacketRejection::Capacity)
        )));
    }
    assert_eq!(pool.pool.lock().dial_failures, 0);
    assert!(pool.pool.lock().next_dial_at.is_none());
    let session = pool
        .offer(|| async { Ok(TestSession::new()) })
        .await
        .expect("released capacity must admit without a synthetic backoff");
    assert!(!session.is_closed());
}

/// v2: a panicking dial surfaces as an internal failure to every
/// waiter; the inflight entry clears and the next offer re-dials.
#[tokio::test(start_paused = true)]
async fn dial_panic_wakes_waiters_and_reelects() {
    let pool = Arc::new(pool(SessionPoolConfig::default()));
    let attempts = Arc::new(AtomicUsize::new(0));
    let a = Arc::clone(&attempts);
    let result = pool
        .offer(move || {
            let n = a.fetch_add(1, Ordering::Relaxed);
            async move {
                if n == 0 {
                    panic!("boom")
                } else {
                    Ok(TestSession::new())
                }
            }
        })
        .await;
    assert!(result.is_err(), "panicking dial surfaces as failure");
    assert_eq!(attempts.load(Ordering::Relaxed), 1);
    assert!(pool.pool.lock().dial_done.is_none());
    // Past the short backoff, a fresh offer re-dials and succeeds.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let a2 = Arc::clone(&attempts);
    let session = pool
        .offer(move || {
            a2.fetch_add(1, Ordering::Relaxed);
            async { Ok(TestSession::new()) }
        })
        .await
        .unwrap();
    assert!(!session.is_closed());
}

/// Shutdown aborts the in-flight dial, wakes every waiter with PoolClosed,
/// and rejects later offers.
#[tokio::test(start_paused = true)]
async fn shutdown_wakes_leader_and_waiters() {
    let pool = Arc::new(pool(SessionPoolConfig::default()));
    let p1 = Arc::clone(&pool);
    let leader = tokio::spawn(async move {
        p1.offer(|| async {
            futures_util::future::pending::<anyhow::Result<Arc<TestSession>>>().await
        })
        .await
    });
    let p2 = Arc::clone(&pool);
    let waiter = tokio::spawn(async move { p2.offer(|| async { Ok(TestSession::new()) }).await });
    tokio::time::sleep(Duration::from_millis(100)).await;
    pool.shutdown();
    assert!(waiter.await.unwrap().is_err(), "waiter must see PoolClosed");
    assert!(
        leader.await.unwrap().is_err(),
        "leader's dial must abort with PoolClosed"
    );
    pool.shutdown(); // idempotent
    assert!(
        pool.offer(|| async { Ok(TestSession::new()) })
            .await
            .is_err(),
        "offers stay rejected after shutdown"
    );
}

#[tokio::test]
async fn shutdown_during_dial_factory_never_polls_dial() {
    let pool = Arc::new(pool(SessionPoolConfig::default()));
    let calls = Arc::new(AtomicUsize::new(0));
    let (dial_lifetime, discarded) = tokio::sync::oneshot::channel::<()>();
    let result = pool
        .offer({
            let pool = Arc::clone(&pool);
            let calls = Arc::clone(&calls);
            move || {
                calls.fetch_add(1, Ordering::Relaxed);
                pool.shutdown();
                async move {
                    calls.fetch_add(1, Ordering::Relaxed);
                    drop(dial_lifetime);
                    Ok(TestSession::new())
                }
            }
        })
        .await;

    assert!(result.is_err());
    let _ = discarded.await;
    assert_eq!(
        calls.load(Ordering::Relaxed),
        1,
        "the factory must run, but shutdown must prevent polling its dial future"
    );
}

#[tokio::test(start_paused = true)]
async fn shutdown_before_ensure_does_not_register_janitor_or_prewarm() {
    let pool = Arc::new(pool(SessionPoolConfig {
        janitor_interval: Duration::from_secs(1),
        ..Default::default()
    }));
    let prewarm_calls = Arc::new(AtomicUsize::new(0));
    pool.shutdown();
    pool.ensure_janitor(1, Duration::from_secs(60), {
        let prewarm_calls = Arc::clone(&prewarm_calls);
        move || {
            let prewarm_calls = Arc::clone(&prewarm_calls);
            async move {
                prewarm_calls.fetch_add(1, Ordering::Relaxed);
                Ok(TestSession::new())
            }
        }
    });
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!({
        let pool = pool.pool.lock();
        pool.sessions.is_empty()
            && pool.provisional.is_empty()
            && pool.dial_done.is_none()
            && !pool.janitor_running
    });
    assert_eq!(prewarm_calls.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn refused_janitor_spawn_does_not_register_a_running_worker() {
    let owner = Arc::new(crate::runtime::TaskOwner::default());
    let mut pool = pool(SessionPoolConfig::default());
    pool.task_scope = owner.task_scope();
    owner.abort();
    let pool = Arc::new(pool);

    pool.ensure_janitor(1, Duration::from_secs(60), || async {
        Ok(TestSession::new())
    });
    assert!(!pool.pool.lock().janitor_running);
}

#[tokio::test(start_paused = true)]
async fn shutdown_before_first_janitor_poll_exits_without_mutating_pool() {
    let pool = Arc::new(pool(SessionPoolConfig {
        janitor_interval: Duration::from_secs(1),
        ..Default::default()
    }));
    pool.pool.lock().janitor_running = true;
    let _shutdown_listener = pool.shutdown_tx.subscribe();
    pool.shutdown();
    let shutdown_rx = pool.shutdown_tx.subscribe();
    assert!(
        *shutdown_rx.borrow(),
        "first poll observes terminal watch state"
    );
    let prewarm_calls = Arc::new(AtomicUsize::new(0));
    let janitor = tokio::spawn(Arc::clone(&pool).run_janitor(
        Duration::from_secs(60),
        {
            let prewarm_calls = Arc::clone(&prewarm_calls);
            move || {
                let prewarm_calls = Arc::clone(&prewarm_calls);
                async move {
                    prewarm_calls.fetch_add(1, Ordering::Relaxed);
                    Ok(TestSession::new())
                }
            }
        },
        shutdown_rx,
    ));
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert!(
        janitor.is_finished(),
        "terminal janitor must exit on first poll"
    );
    assert!(
        {
            let pool = pool.pool.lock();
            pool.sessions.is_empty() && pool.provisional.is_empty() && pool.dial_done.is_none()
        },
        "terminal janitor must not mutate its pool"
    );
    assert_eq!(prewarm_calls.load(Ordering::Relaxed), 0);
}

/// A session that keeps an idle clock and takes one short stream.
#[derive(Debug)]
struct ClockedSession {
    closed: AtomicBool,
    permits: Arc<tokio::sync::Semaphore>,
    idle: IdleClock,
}

impl ManagedSession for ClockedSession {
    fn active_streams(&self) -> usize {
        1 - self.permits.available_permits()
    }
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }
    fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
    }
    fn permit_released(&self) {
        self.idle.stream_released(self.active_streams());
    }
    fn idle_since(&self) -> Option<Instant> {
        self.idle.idle_since()
    }
    fn try_reserve(self: &Arc<Self>) -> Option<SessionPermit<Self>> {
        let permit = Arc::clone(&self.permits).try_acquire_owned().ok()?;
        self.idle.stream_opened();
        Some(SessionPermit::new(Arc::clone(self), permit))
    }
}

/// The janitor ticks every 10 s and retires a session idle for 15 s. The
/// 10 s tick starts the session's idle age; a stream that opens at 18 s and
/// closes at 19 s is never seen by a tick. The session has still been busy,
/// so it must survive the 30 s tick (11 s idle) and go at 40 s.
#[tokio::test(start_paused = true)]
async fn a_stream_between_two_janitor_ticks_still_resets_the_idle_age() {
    let pool = Arc::new(SessionPool::<ClockedSession>::new(SessionPoolConfig {
        janitor_interval: Duration::from_secs(10),
        max_streams_per_session: 1,
        ..Default::default()
    }));
    let session = Arc::new(ClockedSession {
        closed: AtomicBool::new(false),
        permits: Arc::new(tokio::sync::Semaphore::new(1)),
        idle: IdleClock::new(),
    });
    pool.insert(&session);
    pool.ensure_janitor(0, Duration::from_secs(15), || async {
        unreachable!("no prewarm with a zero floor")
    });

    tokio::time::sleep(Duration::from_secs(18)).await;
    let permit = session.try_reserve().expect("one slot is free");
    tokio::time::sleep(Duration::from_secs(1)).await;
    drop(permit);
    tokio::time::sleep(Duration::from_secs(12)).await;
    assert!(
        !session.is_closed(),
        "busy at 19 s, so the 30 s tick sees 11 s idle, under the 15 s timeout"
    );
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert!(session.is_closed(), "21 s idle at the 40 s tick");
    pool.shutdown();
}

#[tokio::test(start_paused = true)]
async fn warm_retention_pins_one_idle_session_until_release() {
    let pool = Arc::new(pool(SessionPoolConfig {
        janitor_interval: Duration::from_secs(1),
        ..Default::default()
    }));
    pool.ensure_janitor(0, Duration::from_secs(2), || async {
        unreachable!("a retained idle session already satisfies the floor")
    });
    let session = pool
        .offer(|| async { Ok(TestSession::new()) })
        .await
        .unwrap();

    pool.set_warm_retained(true);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(!session.is_closed(), "warm ownership pins one idle session");

    pool.set_warm_retained(false);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(
        session.is_closed(),
        "unpin restores the configured zero floor"
    );
}

#[tokio::test(start_paused = true)]
async fn warm_unpin_wakes_waiters_without_cutting_live_children() {
    let pool = Arc::new(SessionPool::new(SessionPoolConfig {
        max_sessions: 1,
        max_streams_per_session: 1,
        ..Default::default()
    }));
    let old = ReservedTestSession::new(1);
    pool.insert(&old);
    let held = pool
        .open_with(
            || async { unreachable!("seeded carrier must be reused") },
            |_session, permit| async { Ok::<_, OpenError>(permit) },
        )
        .await
        .unwrap();
    pool.set_warm_retained(true);
    let mut normal = std::pin::pin!(pool.offer(|| async { Ok(ReservedTestSession::new(1)) }));
    let mut speculative = std::pin::pin!(pool.checkout_speculative());
    assert!(futures_util::poll!(normal.as_mut()).is_pending());
    assert!(futures_util::poll!(speculative.as_mut()).is_pending());

    pool.set_warm_retained(false);
    assert_eq!(old.state(), SessionState::Draining);
    assert_eq!(old.active_streams(), 1);
    assert!(!old.is_closed());
    let std::task::Poll::Ready(Ok(SpeculativeCheckout::Detached(reservation))) =
        futures_util::poll!(speculative.as_mut())
    else {
        panic!("unpin stranded a speculative waiter behind a draining carrier");
    };
    let replacement = tokio::time::timeout(Duration::from_secs(1), normal)
        .await
        .expect("unpin stranded the normal offer")
        .unwrap();
    assert!(!Arc::ptr_eq(&replacement, &old));
    assert_eq!(replacement.state(), SessionState::Active);
    assert!(!old.is_closed());
    drop(reservation);
    drop(held);
    pool.shutdown();
}

#[tokio::test(start_paused = true)]
async fn manual_closed_pruning_wakes_capacity_waiters_without_reaping_idle_sessions() {
    let pool = Arc::new(pool(SessionPoolConfig {
        max_sessions: 1,
        max_streams_per_session: 1,
        ..Default::default()
    }));
    let old = TestSession::new();
    old.streams.store(1, Ordering::Relaxed);
    pool.insert(&old);
    let mut normal = std::pin::pin!(pool.offer(|| async { Ok(TestSession::new()) }));
    let mut speculative = std::pin::pin!(pool.checkout_speculative());
    assert!(futures_util::poll!(normal.as_mut()).is_pending());
    assert!(futures_util::poll!(speculative.as_mut()).is_pending());

    old.close();
    assert_eq!(pool.reap_unretained_idle(), 0);
    let SpeculativeCheckout::Detached(reservation) =
        tokio::time::timeout(Duration::from_secs(1), speculative)
            .await
            .expect("closed pruning stranded the speculative checkout")
            .unwrap()
    else {
        panic!("closed pruning must release a carrier slot");
    };
    let replacement = tokio::time::timeout(Duration::from_secs(1), normal)
        .await
        .expect("closed pruning stranded the normal offer")
        .unwrap();
    assert!(!Arc::ptr_eq(&replacement, &old));
    assert_eq!(replacement.state(), SessionState::Active);
    drop(reservation);
    pool.shutdown();
}

#[tokio::test(start_paused = true)]
async fn janitor_preserves_and_replenishes_warm_carriers_while_old_streams_drain() {
    let pool = Arc::new(pool(SessionPoolConfig {
        janitor_interval: Duration::from_secs(1),
        ..Default::default()
    }));
    let old = TestSession::new();
    old.streams.store(1, Ordering::Relaxed);
    old.begin_drain();
    let replacement = TestSession::new();
    pool.insert(&old);
    pool.insert(&replacement);
    pool.set_warm_retained(true);
    let rewarmed = TestSession::new();
    pool.ensure_janitor(0, Duration::from_secs(2), {
        let rewarmed = Arc::clone(&rewarmed);
        move || {
            let rewarmed = Arc::clone(&rewarmed);
            async move { Ok(rewarmed) }
        }
    });

    tokio::time::sleep(Duration::from_secs(5)).await;
    let offered = pool
        .offer(|| async { anyhow::bail!("warm replacement must avoid redial") })
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&offered, &replacement));
    assert!(!old.is_closed(), "the old live stream must survive reaping");

    replacement.streams.store(1, Ordering::Relaxed);
    replacement.begin_drain();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let offered = pool
        .offer(|| async { anyhow::bail!("janitor must restore a reusable warm carrier") })
        .await
        .unwrap();
    assert!(Arc::ptr_eq(&offered, &rewarmed));
    assert!(!old.is_closed());
    assert!(!replacement.is_closed());
    pool.shutdown();
}

#[tokio::test(start_paused = true)]
async fn janitor_dials_past_an_idle_session_to_reach_the_floor() {
    let pool = Arc::new(pool(SessionPoolConfig {
        janitor_interval: Duration::from_secs(1),
        ..Default::default()
    }));
    pool.insert(&TestSession::new());
    let dials = Arc::new(AtomicUsize::new(0));
    pool.ensure_janitor(2, Duration::from_secs(60), {
        let dials = Arc::clone(&dials);
        move || {
            let dials = Arc::clone(&dials);
            async move {
                dials.fetch_add(1, Ordering::Relaxed);
                Ok(TestSession::new())
            }
        }
    });

    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(dials.load(Ordering::Relaxed), 1);
    assert_eq!(pool.live_session_count(), 2);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(
        dials.load(Ordering::Relaxed),
        1,
        "a met floor dials nothing"
    );
    pool.shutdown();
}

/// v2 max-age: past the jittered deadline the session drains (no new
/// channels) and the janitor closes it once empty.
#[tokio::test(start_paused = true)]
async fn max_age_drains_and_janitor_closes_empty_session() {
    let pool = Arc::new(pool(SessionPoolConfig {
        max_session_age: Some(Duration::from_secs(60)),
        janitor_interval: Duration::from_secs(5),
        ..Default::default()
    }));
    pool.ensure_janitor(0, Duration::from_secs(3600), || async {
        unreachable!("no prewarm")
    });
    let session = pool
        .offer(|| async { Ok(TestSession::new()) })
        .await
        .unwrap();
    assert_eq!(session.state(), SessionState::Active);
    // Past 60s × 1.1 (the worst jitter), the janitor has drained it
    // (an empty session may already be closed in the same tick).
    tokio::time::sleep(Duration::from_secs(80)).await;
    assert!(
        session.state() == SessionState::Draining || session.is_closed(),
        "past max-age the session drains"
    );
    // Drained and empty: the janitor closes it.
    tokio::time::sleep(Duration::from_secs(20)).await;
    assert!(session.is_closed());
}

#[tokio::test(start_paused = true)]
async fn dial_single_flight() {
    let pool = Arc::new(pool(SessionPoolConfig::default()));
    let dials = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for _ in 0..4 {
        let pool = Arc::clone(&pool);
        let dials = Arc::clone(&dials);
        handles.push(tokio::spawn(async move {
            pool.offer(move || async move {
                dials.fetch_add(1, Ordering::Relaxed);
                // Hold the in-flight dial so the others must wait.
                tokio::time::sleep(Duration::from_secs(1)).await;
                Ok(TestSession::new())
            })
            .await
        }));
    }
    let results: Vec<_> = futures_util::future::join_all(handles)
        .await
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert!(results.iter().all(|r| r.is_ok()));
    assert_eq!(dials.load(Ordering::Relaxed), 1);
    let first = results[0].as_ref().unwrap();
    assert!(
        results[1..]
            .iter()
            .all(|r| Arc::ptr_eq(r.as_ref().unwrap(), first))
    );
}

#[tokio::test(start_paused = true)]
async fn dial_failures_back_off() {
    let pool = pool(SessionPoolConfig {
        dial_backoff: Duration::from_secs(10),
        max_dial_backoff: Duration::from_secs(60),
        ..Default::default()
    });
    let dials = Arc::new(AtomicUsize::new(0));
    let offer_once = |dials: &Arc<AtomicUsize>| {
        let dials = Arc::clone(dials);
        pool.offer(move || async move {
            dials.fetch_add(1, Ordering::Relaxed);
            anyhow::bail!("boom")
        })
    };
    assert!(offer_once(&dials).await.is_err());
    assert_eq!(dials.load(Ordering::Relaxed), 1);
    // Inside the window callers fail fast instead of parking.
    let start = Instant::now();
    assert!(offer_once(&dials).await.is_err());
    assert_eq!(start.elapsed(), Duration::ZERO);
    assert_eq!(dials.load(Ordering::Relaxed), 1);
    // Past the window the pool redials: 10s base, doubling to 20s.
    tokio::time::advance(Duration::from_secs(10)).await;
    assert!(offer_once(&dials).await.is_err());
    assert_eq!(dials.load(Ordering::Relaxed), 2);
    tokio::time::advance(Duration::from_secs(15)).await;
    assert!(offer_once(&dials).await.is_err());
    assert_eq!(dials.load(Ordering::Relaxed), 2);
    tokio::time::advance(Duration::from_secs(5)).await;
    assert!(offer_once(&dials).await.is_err());
    assert_eq!(dials.load(Ordering::Relaxed), 3);
}

#[tokio::test(start_paused = true)]
async fn dial_backoff_is_capped() {
    let pool = pool(SessionPoolConfig {
        dial_backoff: Duration::from_secs(10),
        max_dial_backoff: Duration::from_secs(15),
        ..Default::default()
    });
    let dials = Arc::new(AtomicUsize::new(0));
    let offer_once = |dials: &Arc<AtomicUsize>| {
        let dials = Arc::clone(dials);
        pool.offer(move || async move {
            dials.fetch_add(1, Ordering::Relaxed);
            anyhow::bail!("boom")
        })
    };
    assert!(offer_once(&dials).await.is_err());
    tokio::time::advance(Duration::from_secs(10)).await;
    assert!(offer_once(&dials).await.is_err());
    assert_eq!(dials.load(Ordering::Relaxed), 2);
    // The raw doubling would give 20s; the cap holds it at 15s.
    tokio::time::advance(Duration::from_secs(14)).await;
    assert!(offer_once(&dials).await.is_err());
    assert_eq!(dials.load(Ordering::Relaxed), 2);
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(offer_once(&dials).await.is_err());
    assert_eq!(dials.load(Ordering::Relaxed), 3);
}

/// A session that cannot serve a stream on arrival, closed or already
/// draining, counts as a dial failure: the breaker arms and the next caller
/// fails fast instead of hot-spinning fresh dials against a server that kills
/// every fresh session.
#[tokio::test(start_paused = true)]
async fn dead_on_arrival_session_engages_the_breaker() {
    let kills: [fn(&TestSession); 2] = [|s| s.close(), |s| s.begin_drain()];
    for kill in kills {
        let pool = pool(SessionPoolConfig::default());
        let dials = Arc::new(AtomicUsize::new(0));
        let offer_dead = |dials: &Arc<AtomicUsize>| {
            let dials = Arc::clone(dials);
            pool.offer(move || async move {
                dials.fetch_add(1, Ordering::Relaxed);
                let session = TestSession::new();
                kill(&session);
                Ok(session)
            })
        };
        let error = tokio::time::timeout(Duration::from_secs(5), offer_dead(&dials))
            .await
            .expect("a spent dial with no live session must fail, not park")
            .unwrap_err();
        let error = format!("{error:#}");
        assert!(error.contains("immediately unusable"), "{error}");
        assert_eq!(dials.load(Ordering::Relaxed), 1);
        let error = offer_dead(&dials).await.unwrap_err().to_string();
        assert!(error.contains("backing off"), "{error}");
        assert_eq!(dials.load(Ordering::Relaxed), 1);
        tokio::time::advance(Duration::from_secs(2)).await;
        let _ = offer_dead(&dials).await;
        assert_eq!(dials.load(Ordering::Relaxed), 2);
    }
}

#[tokio::test(start_paused = true)]
async fn refused_dial_spawn_leaves_no_phantom_dial() {
    let owner = Arc::new(crate::runtime::TaskOwner::default());
    let mut pool = pool(SessionPoolConfig::default());
    pool.task_scope = owner.task_scope();
    owner.abort();

    let result = tokio::time::timeout(
        Duration::from_secs(5),
        pool.offer(|| async { Ok(TestSession::new()) }),
    )
    .await
    .expect("refused dial must not leave an offer waiting");
    assert!(result.is_err());
    assert!(pool.pool.lock().dial_done.is_none());
    assert_eq!(pool.pool.lock().dial_failures, 1);

    // A fresh scope isolates registration cleanup from the terminal owner.
    pool.task_scope = crate::runtime::TaskScope::default();
    tokio::time::advance(pool.config.dial_backoff).await;
    let session = tokio::time::timeout(
        Duration::from_secs(5),
        pool.offer(|| async { Ok(TestSession::new()) }),
    )
    .await
    .expect("following offer must be able to elect a dial")
    .unwrap();
    assert!(!session.is_closed());
}

#[tokio::test(start_paused = true)]
async fn closed_sessions_are_pruned() {
    let pool = pool(SessionPoolConfig::default());
    let s1 = pool
        .offer(|| async { Ok(TestSession::new()) })
        .await
        .unwrap();
    pool.invalidate(&s1);
    let dials = Arc::new(AtomicUsize::new(0));
    let d = Arc::clone(&dials);
    let s2 = pool
        .offer(move || {
            let d = Arc::clone(&d);
            async move {
                d.fetch_add(1, Ordering::Relaxed);
                Ok(TestSession::new())
            }
        })
        .await
        .unwrap();
    assert!(!Arc::ptr_eq(&s1, &s2));
    assert_eq!(dials.load(Ordering::Relaxed), 1);
}

#[tokio::test(start_paused = true)]
async fn shutdown_closes_everything() {
    let pool = pool(SessionPoolConfig::default());
    let s = pool
        .offer(|| async { Ok(TestSession::new()) })
        .await
        .unwrap();
    pool.shutdown();
    assert!(s.is_closed());
    assert_eq!(pool.metrics().sessions, 0);
}

#[tokio::test(start_paused = true)]
async fn retirement_rejects_new_work_but_drains_live_sessions() {
    let pool = SessionPool::new(SessionPoolConfig::default());
    let session = ReservedTestSession::new(1);
    pool.insert(&session);
    let permit = pool.try_reserve(&session).unwrap();

    pool.retire();
    tokio::task::yield_now().await;

    assert_eq!(session.state(), SessionState::Draining);
    assert!(
        !session.is_closed(),
        "retirement must preserve live streams"
    );
    assert!(
        pool.offer(|| async { Ok(ReservedTestSession::new(1)) })
            .await
            .is_err(),
        "retired pools must reject new sessions"
    );

    drop(permit);
    tokio::task::yield_now().await;
    assert!(session.is_closed(), "drained sessions must close promptly");
    assert_eq!(pool.state(), PoolState::Closed);
    assert_eq!(pool.metrics().sessions, 0);
}

#[tokio::test]
async fn refused_retirement_spawn_closes_sessions_without_a_worker() {
    let owner = Arc::new(crate::runtime::TaskOwner::default());
    let mut pool = pool(SessionPoolConfig::default());
    pool.task_scope = owner.task_scope();
    let session = TestSession::new();
    pool.insert(&session);
    owner.abort();

    pool.retire();

    assert!(session.is_closed());
    assert_eq!(pool.state(), PoolState::Closed);
    assert_eq!(pool.metrics().sessions, 0);
}

#[tokio::test(start_paused = true)]
async fn shutdown_after_retirement_force_closes_live_sessions() {
    let pool = pool(SessionPoolConfig::default());
    let session = pool
        .offer(|| async { Ok(TestSession::new()) })
        .await
        .unwrap();
    session.streams.store(1, Ordering::Relaxed);
    pool.retire();
    tokio::task::yield_now().await;
    assert!(!session.is_closed());

    pool.shutdown();

    assert!(session.is_closed());
    assert_eq!(pool.metrics().sessions, 0);
    let storage = Arc::downgrade(&pool.pool);
    drop(pool);
    tokio::task::yield_now().await;
    assert!(
        storage.upgrade().is_none(),
        "drain worker outlived shutdown"
    );
}

#[tokio::test(start_paused = true)]
async fn max_age_drain_wakes_waiters_with_live_children() {
    let pool = Arc::new(SessionPool::new(SessionPoolConfig {
        max_sessions: 1,
        max_streams_per_session: 1,
        max_session_age: Some(Duration::from_secs(60)),
        janitor_interval: Duration::from_secs(5),
        ..Default::default()
    }));
    let old = ReservedTestSession::new(1);
    pool.insert(&old);
    let held = pool
        .open_with(
            || async { unreachable!("seeded carrier must be reused") },
            |_session, permit| async { Ok::<_, OpenError>(permit) },
        )
        .await
        .unwrap();
    pool.ensure_janitor(0, Duration::from_secs(3600), || async {
        unreachable!("zero standby floor must not prewarm")
    });
    tokio::time::sleep(Duration::from_secs(5)).await;
    let mut waiting = std::pin::pin!(pool.offer(|| async { Ok(ReservedTestSession::new(1)) }));
    assert!(futures_util::poll!(waiting.as_mut()).is_pending());
    tokio::time::sleep(Duration::from_secs(80)).await;
    let replacement = tokio::time::timeout(Duration::from_secs(10), waiting)
        .await
        .expect("age drain stranded a waiter behind a live old child")
        .unwrap();
    assert!(!Arc::ptr_eq(&replacement, &old));
    assert_eq!(old.state(), SessionState::Draining);
    assert_eq!(old.active_streams(), 1);
    assert!(!old.is_closed());
    assert_eq!(replacement.state(), SessionState::Active);
    drop(held);
    pool.shutdown();
}

#[tokio::test(start_paused = true)]
async fn running_idle_empty_session_pool_janitor_zero_wakeups_over_120s() {
    use std::task::Context;

    let pool = Arc::new(pool(SessionPoolConfig {
        janitor_interval: Duration::from_secs(30),
        ..Default::default()
    }));
    let shutdown_rx = pool.shutdown_tx.subscribe();
    let mut janitor = std::pin::pin!(Arc::clone(&pool).run_janitor(
        Duration::from_secs(60),
        || async { Ok(TestSession::new()) },
        shutdown_rx,
    ));

    let (counter, waker) = crate::test_support::counting_waker();
    let mut cx = Context::from_waker(&waker);

    assert!(janitor.as_mut().poll(&mut cx).is_pending());
    counter.store(0, Ordering::SeqCst);

    // Advance 120s (4 janitor intervals) while empty and min_idle == 0: 0 wakeups.
    tokio::time::advance(Duration::from_secs(120)).await;
    assert_eq!(
        counter.load(Ordering::SeqCst),
        0,
        "empty SessionPool janitor must park at 0 Hz over 120s"
    );

    // Raising warm_retained wakes the parked janitor immediately.
    pool.set_warm_retained(true);
    assert!(
        counter.load(Ordering::SeqCst) >= 1,
        "set_warm_retained(true) must wake parked janitor"
    );
    pool.set_warm_retained(false);
    assert!(janitor.as_mut().poll(&mut cx).is_pending());
    counter.store(0, Ordering::SeqCst);

    // Still empty and unretained -> stays parked over another 60s.
    tokio::time::advance(Duration::from_secs(60)).await;
    assert_eq!(counter.load(Ordering::SeqCst), 0);

    // Inserting a session wakes the parked janitor immediately.
    let session = TestSession::new();
    pool.insert(&session);
    assert!(
        counter.load(Ordering::SeqCst) >= 1,
        "inserting a session must wake parked janitor"
    );

    pool.shutdown();
    assert!(janitor.as_mut().poll(&mut cx).is_ready());
}

#[tokio::test]
async fn drain_does_not_register_a_pool_dial_but_allows_reuse() {
    use crate::runtime::fence_new_physical_dials;
    let pool = pool(SessionPoolConfig::default());
    use futures_util::FutureExt;
    let offer = || {
        pool.offer(|| -> std::future::Ready<_> { panic!("drain registered a new dial") })
            .now_or_never()
    };
    assert!(fence_new_physical_dials(offer).is_none());
    assert!(pool.pool.lock().dial_done.is_none());
    let live = pool
        .offer(|| async { Ok(TestSession::new()) })
        .await
        .unwrap();
    assert!(Arc::ptr_eq(
        &live,
        &fence_new_physical_dials(offer).unwrap().unwrap()
    ));
}
