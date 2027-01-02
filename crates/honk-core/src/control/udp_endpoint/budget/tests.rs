use super::*;
use stats_alloc::{INSTRUMENTED_SYSTEM, Region};
use std::hash::{BuildHasherDefault, DefaultHasher};

#[test]
fn static_price_is_the_exact_root_debit_and_zero_is_not_admission() {
    let root = MemoryBudget::new(384 << 20);
    let first = PoolMemory::static_bytes_for(1).unwrap();
    assert_eq!(PoolMemory::capacity_for_budget(first - 1), 0);
    assert_eq!(PoolMemory::capacity_for_budget(0), 0);
    assert_eq!(PoolMemory::capacity_for_budget(24 << 20), 1024);
    let embedded = PoolMemory::capacity_for_budget(24 << 16);
    assert!((64..1024).contains(&embedded));
    assert!(PoolMemory::static_bytes_for(embedded + 1).unwrap() > 24 << 16);
    let mut previous = 0;
    for n in 1..=1024 {
        let price = PoolMemory::static_bytes_for(n).unwrap();
        assert!(price > previous);
        previous = price;
    }
    for n in [1, 3, 7, 256, 896, 897, 1024, embedded] {
        let fixed = PoolMemory::new(n, root.clone()).unwrap();
        let price = PoolMemory::static_bytes_for(n).unwrap();
        assert_eq!(root.used(), price);
        assert_eq!(fixed.live_cap.used(), 0);
        assert_eq!(fixed.live_cap.limit(), 96 << 20);
        assert_eq!(PoolMemory::capacity_for_budget(price - 1), n - 1);
        assert_eq!(PoolMemory::capacity_for_budget(price), n);
        drop(fixed);
        assert_eq!(root.used(), 0);
        let short = MemoryBudget::new(price - 1);
        assert!(PoolMemory::new(n, short.clone()).is_err());
        assert_eq!(short.used(), 0);
    }
    assert!(PoolMemory::static_bytes_for(usize::MAX).is_none());
}

#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
#[test]
fn large_capture_udp_is_price_limited_and_starts_without_map_entries() {
    if crate::test_support::run_exact_in_child(
        "HONK_CAPTURE_POOL_IDLE_CHILD",
        "control::udp_endpoint::budget::tests::large_capture_udp_is_price_limited_and_starts_without_map_entries",
    ) {
        return;
    }
    let mut previous = 1024;
    for gib in [2, 4] {
        let root = MemoryBudget::new(gib << 30);
        let allowance = root.limit() / 16;
        let n = PoolMemory::capacity_for_budget(allowance);
        let price = PoolMemory::static_bytes_for(n).unwrap();
        assert!(n > previous && price <= allowance);
        assert!(PoolMemory::static_bytes_for(n + 1).unwrap() > allowance);
        previous = n;
        let region = Region::new(&INSTRUMENTED_SYSTEM);
        let pool = UdpEndpointPool::with_packet_reply_factory(
            (n, None),
            Arc::new(SystemUdpReplySocketFactory),
            Arc::clone(&root),
        )
        .unwrap();
        let stats = region.change();
        let idle = stats.bytes_allocated - stats.bytes_deallocated;
        assert_eq!(pool.endpoints.capacity(), 0);
        assert_eq!(pool.sources.capacity(), 0);
        assert_eq!(pool.removal_dirty.lock().capacity(), 0);
        let live = pool.live_cap.as_ref().unwrap();
        assert_eq!((live.used(), live.limit()), (0, root.limit() / 4));
        assert_eq!(root.used(), price);
        assert!(idle < price / 16);
        println!("UDP_IDLE root_gib={gib} capacity={n} price={price} heap={idle}");
        drop(pool);
        assert_eq!(root.used(), 0);
    }
}

#[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
#[test]
fn shard_peak_covers_replacements_and_unconsumed_vacancies() {
    if crate::test_support::run_exact_in_child(
        "HONK_SHARD_PEAK_CHILD",
        "control::udp_endpoint::budget::tests::shard_peak_covers_replacements_and_unconsumed_vacancies",
    ) {
        return;
    }
    for n in [1usize, 3, 7, 112, 896, 897, 1024] {
        let shards = map_shards(n);
        for probe in [false, true] {
            let map = DashMap::<usize, usize, BuildHasherDefault<DefaultHasher>>::with_hasher_and_shard_amount(Default::default(), shards);
            // Keep every key in one real DashMap shard, including the never-inserted probe.
            let mut keys =
                (0..).filter(|k| (map.hash_usize(k) << 7) >> (usize::BITS - shards.ilog2()) == 0);
            let missing = keys.next().unwrap();
            let mut active: Vec<_> = keys.by_ref().take(n).collect();
            let mut largest = 0;
            let mut peak = 0;
            let mut live = 0;
            let mut measure = |op: &mut dyn FnMut()| {
                let region = Region::new(&INSTRUMENTED_SYSTEM);
                op();
                let d = region.change();
                largest = largest.max(d.bytes_allocated);
                peak = peak.max(live + d.bytes_allocated);
                live += d.bytes_allocated;
                live -= d.bytes_deallocated;
            };
            for &k in &active {
                measure(&mut || {
                    map.insert(k, k);
                });
            }
            for (i, k) in keys.take(128 * n).enumerate() {
                let old = std::mem::replace(&mut active[i % n], k);
                map.remove(&old).unwrap();
                measure(&mut || {
                    map.insert(k, k);
                });
                if probe {
                    measure(&mut || {
                        assert!(matches!(
                            map.entry(missing),
                            dashmap::mapref::entry::Entry::Vacant(_)
                        ));
                    });
                }
            }
            assert_eq!(map.len(), n);
            let buckets = (largest - 16) / (2 * size_of::<usize>() + 1);
            if n == 896 {
                assert_eq!(buckets, if probe { 4096 } else { 2048 });
            }
            if n >= 897 {
                assert_eq!(buckets, 4096);
            }
            assert!(peak <= churn_table_peak::<(usize, usize)>(n + usize::from(probe)).unwrap());
            if probe {
                let stride = size_of::<(EndpointKey, EndpointEntry)>()
                    + size_of::<(SourceScope, Arc<SourceOwner>)>()
                    + 2;
                let shard_peak = (buckets + buckets / 2) * stride * shards;
                assert!(
                    PoolMemory::static_bytes_for(n).unwrap() >= shard_peak,
                    "shard peak at {n} entries"
                );
            }
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_pointer_width = "64"))]
#[tokio::test]
async fn full_foreign_cache_keeps_the_churn_index_within_16384_buckets() {
    if crate::test_support::run_exact_in_child(
        "HONK_REPLY_PEAK_CHILD",
        "control::udp_endpoint::budget::tests::full_foreign_cache_keeps_the_churn_index_within_16384_buckets",
    ) {
        return;
    }
    #[derive(Debug)]
    struct Socket(Arc<UdpSocket>);
    impl UdpReplySocketFactory for Socket {
        fn uses_fd(&self) -> bool {
            false
        }
        fn create(
            &self,
            _: ScopeId,
            _: SocketAddr,
            _: Option<&SourceWork>,
        ) -> io::Result<ReplySocketFd> {
            Ok(ReplySocketFd::Untracked(self.0.clone()))
        }
    }
    let factory = Arc::new(Socket(Arc::new(
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
    )));
    let cache = ForeignReplySockets::new(1024, factory.clone());
    let limit = 7 * 1024;
    let address = |i: u32| SocketAddr::from((std::net::Ipv4Addr::from(i).octets(), 42));
    for i in 0..limit {
        cache.get(ScopeId::HOST, address(i), None).unwrap();
    }
    let mut min = usize::MAX;
    let mut max = 0;
    for i in limit..129 * limit {
        let region = Region::new(&INSTRUMENTED_SYSTEM);
        let reply = cache.get(ScopeId::HOST, address(i), None).unwrap();
        let bytes = region.change().bytes_allocated;
        min = min.min(bytes);
        max = max.max(bytes);
        drop(reply);
    }
    assert_eq!(
        max - min,
        16384 * 17 + 16,
        "largest replacement index allocation"
    );
    let keys = cache.cached();
    assert_eq!(keys.len(), limit as usize);
    assert_eq!(keys[0].1, address(128 * limit));
    let empty = ForeignReplySockets::new(0, factory);
    assert!(!Arc::ptr_eq(
        &empty.get(ScopeId::HOST, address(0), None).unwrap(),
        &empty.get(ScopeId::HOST, address(0), None).unwrap()
    ));
    assert!(empty.cached().is_empty());
}

#[tokio::test]
async fn live_udp_cap_protects_tcp_and_refunds_original_owners() {
    use crate::control::packet_endpoint::tests::{established_tcp, scope};
    let budget = MemoryBudget::new(384 << 20);
    let (scope, owner) = scope(&budget);
    let driver = tokio::spawn(owner.run());
    let pool = Arc::new(
        UdpEndpointPool::with_packet_reply_factory(
            (1024, None),
            Arc::new(SystemUdpReplySocketFactory),
            budget.clone(),
        )
        .unwrap(),
    );
    let cap = pool.live_cap.as_ref().unwrap();
    let baseline = budget.used();
    assert_eq!(cap.used(), 0);
    let slow = Arc::new(Semaphore::new(1024));
    let stats = StatsManager::new();
    let dst = SocketAddr::from(([198, 51, 100, 4], 443));
    let mut leases = vec![];
    let mut refused = 0;
    for port in 10000..11024 {
        match pool.reserve_or_enqueue_at(
            scope.scope(),
            SocketAddr::from(([192, 0, 2, 3], port)),
            dst,
            b"x",
            None,
            UdpFlowOwner::packet(),
            pool.initialization_epoch(),
            slow.clone().try_acquire_owned().unwrap(),
            queue_now(),
            &stats,
        ) {
            EndpointReservation::Initializing(lease) => {
                leases.push(lease);
                for registry in [&pool.drivers, &pool.source_tasks] {
                    if registry
                        .lock()
                        .spawn(std::future::pending(), RECEIVE_BYTES)
                        .is_err()
                    {
                        refused += 1;
                    }
                }
            }
            EndpointReservation::CapacityRejected => refused += 1,
            _ => panic!("unexpected UDP reservation"),
        }
    }
    assert!(!leases.is_empty() && refused != 0);
    assert!(cap.used() <= 96 << 20 && cap.used() > 95 << 20);
    let tail = cap.reserve(cap.limit() - cap.used()).unwrap();
    let charged = budget.used();
    assert!(pool.reserve_entry_memory(0).is_err());
    for registry in [&pool.drivers, &pool.slow_tasks, &pool.source_tasks] {
        assert!(registry.lock().spawn(async {}, 0).is_err());
    }
    assert_eq!(budget.used(), charged);
    let (flow, _) = tokio::time::timeout(Duration::from_secs(2), established_tcp(&scope, dst))
        .await
        .unwrap();
    drop((flow, tail, leases));
    for registry in [&pool.drivers, &pool.source_tasks] {
        registry.lock().abort_all();
    }
    scope.shutdown(true);
    driver.await.unwrap();
    assert!(pool.shutdown().await.joined);
    assert_eq!(cap.used(), 0);
    assert!(budget.used() <= baseline);
    drop((pool, scope));
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn completed_tasks_keep_live_credit_until_join_and_root_refusal_refunds_it() {
    let root = MemoryBudget::new(384 << 20);
    let pool = UdpEndpointPool::with_packet_reply_factory(
        (1, None),
        Arc::new(SystemUdpReplySocketFactory),
        root.clone(),
    )
    .unwrap();
    let cap = pool.live_cap.as_ref().unwrap();
    let fixed = root.used();
    let full = root.reserve(root.limit() - fixed).unwrap();
    assert!(pool.reserve_entry_memory(0).is_err());
    assert!(pool.slow_tasks.lock().spawn(async {}, 1).is_err());
    assert_eq!(cap.used(), 0);
    drop(full);
    for registry in [&pool.drivers, &pool.source_tasks, &pool.slow_tasks] {
        registry.lock().spawn(async {}, RECEIVE_BYTES).unwrap();
    }
    while pool
        .completed_tasks
        .as_ref()
        .unwrap()
        .load(Ordering::Acquire)
        != 3
    {
        tokio::task::yield_now().await;
    }
    assert!(cap.used() >= 3 * RECEIVE_BYTES);
    assert_eq!(root.used() - fixed, cap.used());
    pool.reap_tasks();
    assert_eq!((root.used(), cap.used()), (fixed, 0));
}
