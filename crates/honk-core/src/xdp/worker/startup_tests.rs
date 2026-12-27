use super::*;
use crate::control::ShutdownIntent;

fn shared(workers: u8, budget: &Arc<MemoryBudget>) -> Arc<Shared> {
    Shared::new(workers, 128, 2, budget, Arc::new(AtomicBool::new(false)))
        .unwrap()
        .0
}

async fn local_groups(
    workers: usize,
    budget: &Arc<MemoryBudget>,
    gate: Arc<AtomicBool>,
) -> (PacketEndpoints, PacketEndpointOwner, Vec<Vec<Realm>>) {
    let (realm, owners) = capture_realm(1500, 1, 256, workers, 1, budget).unwrap();
    realm.install_admission_fence(gate).unwrap();
    let plane = crate::control::tests::support::control_plane(Config::default());
    let (endpoints, mut supervisor, drivers) =
        PacketEndpoints::start_driven(plane, vec![(realm, owners)], 1, None, ScopeId::HOST)
            .await
            .unwrap();
    let link = LogicalLink {
        mtu: 1500,
        mac: [2; 6],
        path: LinkPath {
            physical_ifindex: 1,
            vlan_tci: [0; 2],
            vlan_proto: [0; 2],
            vlan_count: 0,
        },
    };
    let mut sets: Vec<_> = drivers
        .into_iter()
        .map(|mut driver| {
            driver.make_local(workers).unwrap();
            driver.enable_generated_udp();
            vec![Realm {
                realm_id: 1,
                members: vec![0],
                device: 0,
                link,
                driver,
                generated: generated_layout(link, false),
                reply_header: None,
                pending: [None, None],
            }]
        })
        .collect();
    poll_fn(|cx| {
        for r in sets.iter_mut().flatten() {
            r.driver.service(cx, Instant::now());
        }
        supervisor.poll_ready(cx)
    })
    .await
    .unwrap();
    (endpoints, supervisor, sets)
}

#[tokio::test]
async fn secondary_issuers_keep_full_rings_before_optional_local_growth() {
    check_four_issuers(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn four_bound_issuers_keep_wide_windows_during_udp_exchange() {
    check_four_issuers(false).await;
}

async fn check_four_issuers(tight: bool) {
    let budget = MemoryBudget::new(CAPTURE_MEMORY);
    let gate = Arc::new(false.into());
    let (endpoints, supervisor, mut sets) = local_groups(4, &budget, Arc::clone(&gate)).await;
    let probe_poll = Poller::new(&budget, 0).unwrap();
    let (probe_endpoints, probe_supervisor, mut probe_sets) =
        local_groups(1, &budget, Arc::new(false.into())).await;
    let before = budget.used();
    probe_sets[0][0]
        .driver
        .bind_worker_epoll(probe_poll.fd.clone(), 0, None)
        .unwrap();
    let primary_tier = probe_sets[0][0]
        .driver
        .owner_scope()
        .bound_native_udp_buffers();
    let per_issuer = budget.used() - before;
    probe_endpoints.close();
    for r in probe_sets.iter_mut().flatten() {
        r.driver.service_closing(
            &mut Context::from_waker(std::task::Waker::noop()),
            Instant::now(),
        );
    }
    drop(probe_sets);
    probe_supervisor.run().await.unwrap();
    drop((probe_endpoints, probe_poll));
    if let Some(Err(Some(errno @ (libc::EPERM | libc::EACCES | libc::ENOSYS | libc::EOPNOTSUPP)))) =
        primary_tier
    {
        eprintln!(
            "SKIPPED_HOST_UNAVAILABLE: {}",
            io::Error::from_raw_os_error(errno)
        );
        endpoints.close();
        for r in sets.iter_mut().flatten() {
            r.driver.service_closing(
                &mut Context::from_waker(std::task::Waker::noop()),
                Instant::now(),
            );
        }
        drop(sets);
        supervisor.run().await.unwrap();
        return;
    }
    assert_eq!(primary_tier, Some(Ok(64)));
    assert!(
        !widen_local_group_across(&mut sets, 1, 448),
        "missing issuer reactors"
    );
    let state = |d: &PacketDriver| {
        (
            d.worker(),
            d.owner_scope().bound_native_udp_buffers(),
            d.local_output_window(),
        )
    };
    let mut widened = false;
    let pressure = std::thread::scope(|threads| {
        let mut grants = Vec::new();
        let mut finishes = Vec::new();
        let (report, tiers) = std::sync::mpsc::channel();
        for _ in 0..4 {
            let (ready, registered) = std::sync::mpsc::channel();
            let budget = &budget;
            let (send, startup) = oneshot::channel::<StartupGrant>();
            let (finish, released) = std::sync::mpsc::channel::<bool>();
            let report = report.clone();
            grants.push(send);
            let runtime = tokio::runtime::Handle::current();
            let capture = &endpoints;
            let worker = threads.spawn(move || {
                let poll = Poller::new(budget, 0).unwrap();
                ready.send(()).unwrap();
                let mut bound = futures::executor::block_on(async {
                    startup.await.unwrap().bind(&poll).await.unwrap()
                });
                report.send(state(&bound[0].driver)).unwrap();
                if released.recv() == Ok(true) {
                    let realm = bound.pop().unwrap();
                    runtime.block_on(realm.driver.check_bound_udp_exchange(poll, capture));
                }
                for r in &mut bound {
                    r.driver.service_closing(
                        &mut Context::from_waker(std::task::Waker::noop()),
                        Instant::now(),
                    );
                }
            });
            registered.recv().unwrap();
            finishes.push((finish, worker));
        }
        drop(report);
        // The epoll sets are already funded, as they are before real driver grants.
        // Leave all four issuers their actual charge, but not a window replacement.
        let pressure = tight.then(|| {
            budget
                .reserve(budget.limit() - budget.used() - 4 * per_issuer)
                .unwrap()
        });

        futures::executor::block_on(StartupGrant::dispatch(
            grants,
            &mut sets,
            Some(|bound: &mut [Vec<Realm>]| {
                widened = widen_local_group_across(bound, 1, 448);
            }),
        ))
        .unwrap();
        let mut actual: Vec<_> = (0..4)
            .map(|_| tiers.recv_timeout(Duration::from_secs(4)).unwrap())
            .collect();
        actual.sort_by_key(|s| s.0);
        let window = if tight { (8, 64) } else { (32, 448) };
        for (id, tier) in actual.into_iter().enumerate() {
            assert_eq!(tier, (id, Some(Ok(64)), window), "worker issuer and window");
        }
        assert_eq!(widened, !tight);
        if !tight {
            gate.store(true, Ordering::Release);
            endpoints.capture_ready().unwrap();
            let (go, worker) = finishes.remove(1);
            go.send(true).unwrap();
            worker.join().unwrap();
        } else {
            endpoints.close();
        }
        drop(finishes);
        pressure
    });
    drop(sets);
    supervisor.run().await.unwrap();
    drop((pressure, endpoints));
    assert_eq!(budget.used(), 0);
    if tight {
        println!(
            "WAVE2_ISSUERS_EXECUTED secondary=3 buffers=64 narrow=true measured_net_bytes={per_issuer}"
        );
    } else {
        println!("WIDE_ISSUERS_EXCHANGE_EXECUTED workers=4 buffers=64 window=32/448 secondary=1");
    }
}

#[tokio::test]
async fn cancelled_window_loan_returns_bound_drivers_on_the_issuer() {
    let budget = MemoryBudget::new(CAPTURE_MEMORY);
    let (endpoints, supervisor, mut groups) =
        local_groups(2, &budget, Arc::new(false.into())).await;
    let secondary = groups.pop().unwrap();
    let scope = secondary[0].driver.owner_scope().clone();
    let parked = Arc::new(Mutex::new(ParkedRealms::default()));
    let (bound, wait) = oneshot::channel();
    let (release, resume) = oneshot::channel();
    let loan = WindowLoan {
        groups: parked.clone(),
        index: 0,
    };
    let grant = StartupGrant {
        realms: secondary,
        window: Some((loan, bound, resume)),
    };
    let worker_budget = budget.clone();
    let worker = std::thread::spawn(move || {
        let poll = Poller::new(&worker_budget, 0).unwrap();
        futures::executor::block_on(grant.bind(&poll))
            .err()
            .unwrap()
    });
    wait.await.unwrap();
    assert_eq!(parked.lock()[0].len(), 1);
    match scope
        .bound_native_udp_buffers()
        .expect("parked driver must have a registered queue")
    {
        Ok(tier) => assert_eq!(tier, 64),
        Err(Some(errno)) => assert!(matches!(
            errno,
            libc::EPERM | libc::EACCES | libc::ENOSYS | libc::EOPNOTSUPP
        )),
        Err(None) => assert_eq!(std::env::var("HONK_UDP_IO_BACKEND").as_deref(), Ok("epoll")),
    }
    drop(release);
    assert_eq!(
        worker.join().unwrap().to_string(),
        "XDP window decision cancelled"
    );
    assert!(parked.lock()[0].is_empty());
    assert_eq!(scope.bound_native_udp_buffers(), None);
    endpoints.close();
    for r in groups.iter_mut().flatten() {
        r.driver.service_closing(
            &mut Context::from_waker(std::task::Waker::noop()),
            Instant::now(),
        );
    }
    drop(groups);
    assert_eq!(
        supervisor.run().await.unwrap_err().to_string(),
        "packet scope driver abandoned its scope before finish"
    );
    drop((scope, endpoints));
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn funded_epoll_reactors_allow_local_window_growth() {
    let budget = MemoryBudget::new(CAPTURE_MEMORY);
    let (endpoints, supervisor, mut groups) =
        local_groups(2, &budget, Arc::new(false.into())).await;
    let polls = [(); 2].map(|_| Poller::new(&budget, 0).unwrap());
    // Enough for both epoll queues, less than the eight-slab minimum for even one ring.
    let pressure = budget
        .reserve(budget.limit() - budget.used() - (256 << 10))
        .unwrap();
    for (r, poll) in groups.iter_mut().flatten().zip(&polls) {
        r.driver
            .bind_worker_epoll(poll.fd.clone(), 0, None)
            .unwrap();
        assert!(matches!(
            r.driver.owner_scope().bound_native_udp_buffers(),
            Some(Err(_))
        ));
    }
    drop(pressure);
    assert!(widen_local_group_across(&mut groups, 1, 448));
    endpoints.close();
    for r in groups.iter_mut().flatten() {
        assert_eq!(r.driver.local_output_window(), (32, 448));
        r.driver.service_closing(
            &mut Context::from_waker(std::task::Waker::noop()),
            Instant::now(),
        );
    }
    drop((groups, polls));
    supervisor.run().await.unwrap();
    drop(endpoints);
    assert_eq!(budget.used(), 0);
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
    assert!(workers.prepare_relays(&budget).unwrap());
    let _primary = workers.start_relay(0).unwrap().unwrap();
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

#[tokio::test]
async fn activation_and_external_failure_wake_distinct_waiters() {
    use std::task::{Wake, Waker};
    #[derive(Default)]
    struct Count(AtomicUsize);
    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    let budget = MemoryBudget::new(CAPTURE_MEMORY);
    let plane = crate::control::tests::support::control_plane(Config::default());
    let shutdown = plane.shutdown_intent();
    let workers = shared(1, &budget);
    let gate = &workers.admission;
    let shadow = gateway::GatewayShadow::new(
        false,
        &plane,
        Diagnostics::new(&budget, 1, 0, std::iter::empty()).unwrap(),
        gate.clone(),
        workers.coordinator_wake.clone(),
    );
    let (endpoints, owner) =
        PacketEndpoints::new(plane, vec![capture_scope(1500, 1, 16, &budget).unwrap()], 1)
            .await
            .unwrap();
    workers.ready(0);
    let packet = Arc::new(Count::default());
    let coordinator = Arc::new(Count::default());
    let cw = Waker::from(coordinator.clone());
    let mut cx = Context::from_waker(&cw);
    workers.slots[0].wake.register(&Waker::from(packet.clone()));
    assert!(workers.poll_worker_failure(&mut cx).is_pending());
    workers
        .activate(&shutdown, &endpoints, std::iter::empty())
        .unwrap();
    assert_eq!(
        packet.0.load(Ordering::SeqCst),
        1,
        "activation did not wake owner zero"
    );
    assert_eq!(coordinator.0.load(Ordering::SeqCst), 0);
    let hold = workers
        .peers
        .retain(
            ScopeId::allocate().unwrap(),
            tests::source(4000, None),
            tests::path(),
            Instant::now(),
            false,
        )
        .unwrap();
    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _hold = hold;
        panic!("peer unwind");
    }));
    assert!(unwind.is_err());
    assert!(!gate.load(Ordering::SeqCst));
    assert_eq!(
        coordinator.0.load(Ordering::SeqCst),
        1,
        "peer failure did not wake coordinator"
    );
    assert!(workers.poll_worker_failure(&mut cx).is_pending());
    let first = OnceLock::new();
    shadow.publish_failure(&first, io::Error::from_raw_os_error(libc::EIO));
    assert_eq!(
        coordinator.0.load(Ordering::SeqCst),
        2,
        "gateway failure did not wake coordinator"
    );
    shadow.publish_failure(&first, io::Error::from_raw_os_error(libc::EPERM));
    assert_eq!(first.get().unwrap().raw_os_error(), Some(libc::EIO));
    assert_eq!(packet.0.load(Ordering::SeqCst), 1);
    endpoints.close();
    owner.run().await.unwrap();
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
    assert!(workers.prepare_relays(&budget).unwrap());
    let _primary = workers.start_relay(0).unwrap().unwrap();
    let peer = Poller::new(&budget, 0).unwrap();
    workers
        .coordinator_wake
        .register(&std::task::Waker::from(Arc::new(FailedWake)));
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
        workers.lifecycle.lock().failure().unwrap().to_string(),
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
        assert!(!workers.prepare_relays(&budget).unwrap());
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
    assert!(workers.prepare_relays(&budget).unwrap());
    let _primary = workers.start_relay(0).unwrap().unwrap();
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
    assert!(workers.prepare_relays(&budget).unwrap());
    let _primary = workers.start_relay(0).unwrap().unwrap();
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
            .activate(&shutdown, &endpoints, std::iter::empty())
            .is_err()
    );
    assert!(!before.admission.load(Ordering::Acquire));

    let late = shared(1, &budget);
    assert!(late.prepare_relays(&budget).unwrap());
    let primary = late.start_relay(0).unwrap().unwrap();
    late.ready(0);
    let packet = endpoints.realm(id).unwrap();
    let probe = std::iter::once_with(|| {
        late.failed(0, anyhow::anyhow!("failed during final PF check"));
        (packet, 1, true)
    });
    assert!(late.activate(&shutdown, &endpoints, probe).is_err());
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
                .activate(&shutdown, &endpoints, std::iter::empty())
                .is_err()
        );
        assert!(!after.admission.load(Ordering::Acquire));
        after.ready(last);
        let poll = Poller::new(&budget, 0).unwrap();
        after.slots[last]
            .wake
            .register(&std::task::Waker::from(Arc::clone(&poll.wake)));
        assert!(!poll.wake.is_pending());
        after
            .activate(&shutdown, &endpoints, std::iter::empty())
            .unwrap();
        assert!(after.admission.load(Ordering::Acquire));
        assert!(poll.wake.is_pending());
        // An external backend can close the raw gate after publication. Startup is one-shot.
        after.admission.store(false, Ordering::Release);
        assert!(
            after
                .activate(&shutdown, &endpoints, std::iter::empty())
                .is_err()
        );
        assert!(!after.admission.load(Ordering::Acquire));
    }
    let running = shared(1, &budget);
    running.ready(0);
    running
        .activate(&shutdown, &endpoints, std::iter::empty())
        .unwrap();
    running.failed(0, anyhow::anyhow!("failed after activation"));
    assert!(!running.admission.load(Ordering::Acquire));

    let requested = shared(1, &budget);
    requested.ready(0);
    shutdown.request();
    assert!(
        requested
            .activate(&shutdown, &endpoints, std::iter::empty())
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
            tokio::runtime::Handle::current().metrics().num_workers(),
            false,
            shutdown.clone(),
        )
        .unwrap(),
    ];
    let limit = Duration::from_secs(5);
    tokio::time::timeout(
        limit,
        poll_fn(|cx| {
            shared.coordinator_wake.register(cx.waker());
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
            tokio::runtime::Handle::current().metrics().num_workers(),
            false,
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
            .activate(&shutdown, &endpoints, std::iter::empty())
            .is_err()
    );
    drop((grant, refused));
    {
        let mut queues = Vec::new();
        let mut warned = false;
        let mut rollback = std::pin::pin!(Worker::stop_and_join(
            &shared,
            &mut workers,
            &mut queues,
            true,
            Instant::now(),
            &mut warned
        ));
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
fn one_detach_deadline_requires_every_live_owner_ack() {
    let budget = MemoryBudget::new(32 << 20);
    for w in [3, 4] {
        let shared = shared(w, &budget);
        let close_start = Instant::now();
        let deadline = close_start + Duration::from_secs(60);
        shared.quiesce(0..usize::from(w), deadline);
        shared.quiesce(0..usize::from(w), deadline + DETACH_BUDGET);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        for id in (0..usize::from(w)).rev() {
            assert_eq!(
                shared.lifecycle.lock().owners[id].drain.deadline(),
                Some(deadline)
            );
            assert!(
                shared
                    .poll_quiesced(&mut cx, 0..usize::from(w))
                    .is_pending()
            );
            shared.acknowledge_quiescence(id);
            assert_eq!(
                shared.unquiesced_workers(0..usize::from(w)),
                (0..id).collect::<Vec<_>>()
            );
            shared.slots[id]
                .kick_gate
                .with_kick(false, || panic!("quiesced kick"))
                .unwrap();
        }
        assert!(matches!(
            shared.poll_quiesced(&mut cx, 0..usize::from(w)),
            Poll::Ready(Ok(()))
        ));
    }
    let expired = shared(4, &budget);
    let start = Instant::now() - DETACH_BUDGET;
    expired.quiesce(0..4, start + DETACH_BUDGET);
    expired.quiesce(0..4, Instant::now() + DETACH_BUDGET);
    for id in 0..4 {
        expired.acknowledge_quiescence(id);
        expired.slots[id]
            .kick_gate
            .with_kick(false, || panic!("expired kick"))
            .unwrap();
    }
    assert!(
        expired
            .poll_quiesced(&mut Context::from_waker(std::task::Waker::noop()), 0..4)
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
    let epolls: Vec<_> = (0..4).map(|_| Poller::new(&budget, 0).unwrap()).collect();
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

#[tokio::test]
async fn partial_start_returns_ports_while_live_worker_quiesces() -> anyhow::Result<()> {
    use std::io::Read as _;
    let budget = MemoryBudget::new(CAPTURE_MEMORY);
    let (workers, mut inboxes) = Shared::new(2, 128, 2, &budget, Arc::new(true.into()))?;
    let config = Config::default();
    let poll = AdaptivePoll::new(polling::PollingPublication::new(&config), None);
    let plane = crate::control::tests::support::control_plane(config);
    let shutdown = plane.shutdown_intent();
    let (endpoints, owner) =
        PacketEndpoints::new(plane, vec![capture_scope(1500, 1, 16, &budget)?], 1).await?;
    let (grant, startup) = oneshot::channel();
    let mut live = Worker::start(
        0,
        workers.clone(),
        &mut vec![],
        endpoints.clone(),
        inboxes.remove(0),
        startup,
        poll,
        budget.clone(),
        1,
        false,
        shutdown,
    )?;
    assert!(
        grant
            .send(StartupGrant {
                realms: vec![],
                window: None
            })
            .is_ok()
    );
    let control = live.test_control();
    poll_fn(|cx| {
        workers.coordinator_wake.register(cx.waker());
        if workers.lifecycle.lock().owners[0].ready {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    let limit = Instant::now() + Duration::from_secs(5);
    let pause = control.arm(polling::testing::Point::BeforeQuiesce, limit);
    let (fd, mut peer) = std::os::unix::net::UnixStream::pair()?;
    peer.set_nonblocking(true)?;
    let rollback_budget = budget.child(8192).unwrap();
    let mut rollback = Some((fd, rollback_budget.reserve(4096).unwrap()));
    assert_eq!(rollback_budget.used(), 4096);
    {
        let mut drain = std::pin::pin!(coordinator::drain_live_and_rollback(
            &workers,
            std::iter::once(live.owner_id),
            limit,
            Some(|| {
                drop(rollback.take());
                Ok(false)
            })
        ));
        assert!(futures::poll!(&mut drain).is_pending());
        let observation = pause.wait();
        let closed = peer.read(&mut [0; 1]);
        let refunded = rollback_budget.used();
        let unacked = workers.unquiesced_workers(0..1);
        pause.release();
        assert!(observation.is_ok(), "live worker never reached quiescence");
        assert_eq!(
            closed.ok(),
            Some(0),
            "rollback FD must close before the live worker ACK"
        );
        assert_eq!(refunded, 0, "the returned FD must release its own credit");
        assert_eq!(unacked, [0]);
        drain.await??;
    }
    assert!(workers.unquiesced_workers(0..1).is_empty());
    endpoints.close();
    owner.run().await?;
    live.join().await?;
    Ok(())
}

#[tokio::test]
async fn sibling_failure_interrupts_stalled_worker_zero_join() {
    let shared = shared(2, &MemoryBudget::new(CAPTURE_MEMORY));
    let owner = shared.clone();
    let (release, held) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        held.recv().unwrap();
        owner.lifecycle.lock().owners[0].exited = true;
        owner.wake_coordinator();
        Vec::new()
    });
    let mut zero = Worker {
        owner_id: 0,
        shared: shared.clone(),
        thread: Some(thread),
    };
    let outcome = {
        let mut join = std::pin::pin!(zero.join());
        assert!(futures::poll!(&mut join).is_pending());
        shared.failed(1, anyhow::anyhow!("sibling retained actual owners"));
        futures::poll!(join)
    };
    release.send(()).unwrap();
    zero.thread.take().unwrap().join().unwrap();
    assert!(
        matches!(outcome,Poll::Ready(Err(e)) if e.to_string()=="sibling retained actual owners"),
        "sibling failure must interrupt a stalled worker zero join"
    );
}

pub(in crate::xdp) async fn mixed_rollback_real_ports(
    live: (Port<Retained>, DeviceInfo),
    mut rollback: (Port<Retained>, DeviceInfo),
) -> anyhow::Result<()> {
    let root = MemoryBudget::new(CAPTURE_MEMORY);
    let (shared, mut inboxes) = Shared::new(2, 2048, 2, &root, Arc::new(false.into()))?;
    assert!(
        shared
            .placements
            .set(Arc::new(Placements::new(0, &root)?))
            .is_ok()
    );
    let config = Config::default();
    let polling = AdaptivePoll::new(polling::PollingPublication::new(&config), None);
    let plane = crate::control::tests::support::control_plane(config);
    let shutdown = plane.shutdown_intent();
    let pair = capture_scope(1500, 1, 16, &root)?;
    let scope = pair.0.clone();
    let (endpoints, owner) = PacketEndpoints::new(plane, vec![pair], 1).await?;
    let client = "192.0.2.2:41437".parse()?;
    scope
        .datagram_sender("198.51.100.9:443".parse()?)
        .send_to(b"mixed-rollback-cq", client)
        .await?;
    let output = scope.next_output().await.unwrap();
    let bytes = output.packet().len();
    let mut header = [0; 14];
    header[..6].copy_from_slice(&[2, 0, 0, 0, 0, 0x20]);
    header[6..12].copy_from_slice(&rollback.1.mac);
    header[12..].copy_from_slice(&0x0800u16.to_be_bytes());
    rollback.0.transmit_with(
        TxClass::Bulk,
        TxFrame::full(14 + bytes),
        output.into_owner(),
        |out, segments| fill_output(segments, &header, out.cpu_bytes(bytes).unwrap()),
    )?;
    assert_eq!(rollback.0.tx_descriptor_counts(), (1, 0));
    let device = |(mut io, info): (Port<Retained>, DeviceInfo), owner| {
        io.install_kick_gate(shared.kick_gate(owner));
        let q = Queue {
            id: owner as u32,
            observed: io.counters(),
            observed_rings: io.rings(),
            io,
        };
        WorkerDevice {
            index: owner,
            capture: GeneralCapture {
                authority: CaptureAuthority {
                    namespace_cookie: 1,
                    attachment_generation: 1,
                    scope: scope.scope().as_u64(),
                    config_generation: 1,
                    ifindex: info.ifindex,
                    reserved: 0,
                },
                bypass_mark: 0,
                vlan_metadata: info.vlan_metadata,
            },
            info: Arc::new(info),
            role: InterfaceRole::Lan,
            queues: vec![q],
            features: None,
        }
    };
    let (grant, startup) = oneshot::channel();
    let mut worker = Worker::start(
        0,
        shared.clone(),
        &mut vec![device(live, 0)],
        endpoints.clone(),
        inboxes.remove(0),
        startup,
        polling,
        root,
        1,
        false,
        shutdown,
    )?;
    let mut queues = vec![vec![device(rollback, 1)]];
    assert!(
        grant
            .send(StartupGrant {
                realms: vec![],
                window: None
            })
            .is_ok()
    );
    poll_fn(|cx| {
        shared.coordinator_wake.register(cx.waker());
        if shared.lifecycle.lock().owners[0].ready {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    endpoints.close();
    assert!(endpoints.retains_source(scope.scope(), client.ip()));
    let deadline = Instant::now() + DETACH_BUDGET;
    coordinator::drain_live_and_rollback(
        &shared,
        0..1,
        deadline,
        Some(|| coordinator::close_and_drain_rollback_ports(&mut queues, 2, deadline)),
    )
    .await??;
    assert!(queues.is_empty() && shared.unquiesced_workers(0..1).is_empty());
    assert!(!endpoints.retains_source(scope.scope(), client.ip()));
    owner.run().await?;
    worker.join().await?;
    Ok(())
}
