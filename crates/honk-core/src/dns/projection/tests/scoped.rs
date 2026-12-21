use super::*;

#[tokio::test(start_paused = true)]
async fn packet_projection_requires_exact_published_generation_and_rebuilds_predicates() {
    let old = snapshot(1, 1, 2);
    let next = snapshot(2, 2, 1);
    let (projection, _receiver, _ebpf) = projection_for_test(Arc::clone(&old));

    let ip = "192.0.2.92".parse().unwrap();
    let late = "192.0.2.93".parse().unwrap();
    let expires_at = tokio::time::Instant::now() + Duration::from_secs(30);
    projection.submit(Arc::clone(&old), positive("a.test", &[ip], expires_at));
    let publication = projection.prepare_snapshot_publication();
    assert!(!projection.try_submit(&|| false, &next, positive("b.test", &[late], expires_at)));
    assert_eq!(
        projection
            .packet_bitmap(ip, &old.matcher, 1)
            .unwrap()
            .unwrap()
            .words()[0],
        1
    );
    assert!(
        projection
            .packet_bitmap(late, &old.matcher, 1)
            .unwrap()
            .is_none()
    );
    assert!(projection.packet_bitmap(ip, &next.matcher, 2).is_err());
    publication.commit(Arc::clone(&next), None);
    assert_eq!(
        projection
            .packet_bitmap(ip, &next.matcher, 2)
            .unwrap()
            .unwrap()
            .words()[0],
        2
    );
    assert!(projection.packet_bitmap(ip, &old.matcher, 1).is_err());
    assert!(projection.try_submit(&|| false, &old, positive("a.test", &[late], expires_at)));
    assert!(
        projection
            .packet_bitmap(late, &next.matcher, 2)
            .unwrap()
            .is_none()
    );
    projection.submit(
        Arc::clone(&next),
        positive("unknown.test", &[late], expires_at),
    );
    assert_eq!(
        projection
            .packet_bitmap(late, &next.matcher, 2)
            .unwrap()
            .unwrap()
            .words(),
        [0; 8]
    );
    assert_eq!(projection.project(&next).len(), 2);
}

#[tokio::test(start_paused = true)]
async fn pending_packet_observation_keeps_its_absolute_expiry() {
    let old = snapshot(1, 1, 2);
    let next = snapshot(2, 2, 1);
    let (projection, _receiver, _ebpf) = projection_for_test(Arc::clone(&old));

    let ip = "192.0.2.95".parse().unwrap();
    let now = tokio::time::Instant::now();
    projection.submit(
        Arc::clone(&old),
        positive("a.test", &[ip], now + Duration::from_secs(30)),
    );
    let publication = projection.prepare_snapshot_publication();
    let pending = positive(
        "a.test",
        std::slice::from_ref(&ip),
        now + Duration::from_secs(1),
    );
    assert!(!projection.try_submit(&|| false, &next, pending));
    tokio::time::advance(Duration::from_secs(2)).await;
    publication.commit(Arc::clone(&next), None);
    assert!(projection.try_submit(&|| false, &next, pending));
    assert!(
        projection
            .packet_bitmap(ip, &next.matcher, 2)
            .unwrap()
            .is_none()
    );
    assert!(projection.state.lock().owner_domains().is_empty());
    assert!(
        projection
            .packet_bitmap(ip, &next.matcher, 2)
            .unwrap()
            .is_none()
    );
}

fn fact_snapshot(generation: u64) -> Arc<RoutingProjectionSnapshot> {
    let config = honk_config::parser::parse_dae_config(
        "routing { domain(suffix: test) -> block\n fallback: direct }",
    )
    .unwrap();
    Arc::new(RoutingProjectionSnapshot::new(
        generation,
        Arc::new(Router::from_config(&config.routing).unwrap()),
    ))
}

#[tokio::test(start_paused = true)]
async fn packet_cache_hit_shortening_is_applied_exactly() {
    let current = fact_snapshot(1);
    let (projection, _receiver, _backend) = projection_for_test(Arc::clone(&current));

    let ips = ["192.0.2.1".parse().unwrap()];
    let now = tokio::time::Instant::now();
    for ttl in [Duration::from_secs(2), Duration::from_millis(1500)] {
        assert!(projection.try_submit_cache_hit(
            &|| false,
            &current,
            positive("a.test", &ips, now + ttl)
        ));
    }
    tokio::time::advance(Duration::from_millis(1600)).await;
    assert!(
        projection
            .packet_bitmap(ips[0], &current.matcher, 1)
            .unwrap()
            .is_none()
    );
}

#[tokio::test(start_paused = true)]
async fn remaining_owner_keeps_its_bitmap_after_another_owner_changes() {
    for mutation in ["clear", "aba", "insert", "replace", "expire"] {
        let current = fact_snapshot(1);

        let (projection, _receiver, _backend) = projection_for_test(Arc::clone(&current));
        let x = "192.0.2.1".parse().unwrap();
        let y = "192.0.2.2".parse().unwrap();
        let now = tokio::time::Instant::now();
        projection.submit(
            Arc::clone(&current),
            positive("a.test", &[x], now + Duration::from_secs(2)),
        );
        projection.submit(
            Arc::clone(&current),
            positive("b.test", &[x], now + Duration::from_secs(30)),
        );
        let expected = projection.packet_bitmap(x, &current.matcher, 1).unwrap();
        match mutation {
            "clear" => projection.submit(Arc::clone(&current), clear_v4("a.test")),
            "aba" => {
                projection.submit(Arc::clone(&current), clear_v4("a.test"));
                projection.submit(
                    Arc::clone(&current),
                    positive("a.test", &[x], now + Duration::from_secs(2)),
                );
            }
            "insert" => projection.submit(
                Arc::clone(&current),
                positive("c.test", &[y], now + Duration::from_secs(30)),
            ),
            "replace" => projection.submit(
                Arc::clone(&current),
                positive("a.test", &[y], now + Duration::from_secs(2)),
            ),
            "expire" => tokio::time::advance(Duration::from_secs(3)).await,
            _ => unreachable!(),
        }
        assert_eq!(
            projection.packet_bitmap(x, &current.matcher, 1).unwrap(),
            expected,
            "{mutation}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn packet_cache_reuse_preserves_only_the_original_owner_deadline() {
    let current = fact_snapshot(1);

    let (projection, _wake, _backend) = projection_for_test(Arc::clone(&current));
    let ips = ["192.0.2.9".parse().unwrap(); 2];
    let now = tokio::time::Instant::now();
    let row = |revision, seconds| ProjectionObservation::Positive {
        domain: "a.test",
        family: IpVersion::V4,
        ips: &ips,
        expires_at: now + Duration::from_secs(seconds),
        source: crate::dns::projection::ProjectionSource::CacheEntry(revision),
    };
    projection.submit(Arc::clone(&current), row(7, 15));
    for jittered in [14, 16] {
        assert!(projection.try_submit_cache_hit(&|| false, &current, row(7, jittered)));
    }
    assert!(projection.try_submit_cache_hit(&|| false, &current, row(8, 9)));
    assert!(projection.try_submit_cache_hit(&|| false, &current, row(8, 20)));
    tokio::time::advance(Duration::from_secs(9)).await;
    assert!(
        projection
            .packet_bitmap(ips[0], &current.matcher, 1)
            .unwrap()
            .is_none()
    );
}

#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn gateway_fact_requires_present_unanimous_bounded_owners() {
    let ip = "192.0.2.90".parse().unwrap();
    let ips = [ip];
    let now = tokio::time::Instant::now();
    let until = now + Duration::from_secs(30);
    let earlier = now + Duration::from_secs(2);
    let mut state = DesiredState::new(snapshot(1, 1, 2), 64, true);
    assert!(state.gateway_fact(ip, now).is_none());
    for i in 0..32 {
        state.observe(
            positive(
                &format!("zero-{i}.example"),
                &ips,
                if i == 1 { earlier } else { until },
            ),
            now,
        );
    }
    let (zero, expires_at) = state.gateway_fact(ip, now).unwrap();
    assert_eq!(zero.bitmap, [0; 8]);
    assert_eq!(expires_at, earlier);
    assert!(state.gateway_fact(ip, earlier).is_none());
    state.observe(positive("33.example", &ips, until), now);
    assert!(state.gateway_fact(ip, now).is_none());
    state.observe(clear_v4("33.example"), now);
    state.observe(clear_v4("zero-0.example"), now);
    state.observe(positive("a.test", &ips, until), now);
    assert!(state.gateway_fact(ip, now).is_none());
    state.observe(clear_v4("a.test"), now);
    assert_eq!(state.gateway_fact(ip, now).unwrap().0.bitmap, [0; 8]);
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "requires disposable XDP VM and real BPF maps"]
async fn kernel_gateway_global_dns_publication() {
    use crate::xdp::gateway::dns::GatewayDnsBank;
    use honk_ebpf_common::xdp_gateway::{GatewayDnsKey, LocalAddressKey};
    use std::os::unix::fs::MetadataExt;

    // SAFETY: geteuid takes no arguments and reads the calling process's credentials.
    assert_eq!(unsafe { libc::geteuid() }, 0);
    assert!(
        std::fs::read_to_string("/proc/cmdline")
            .unwrap()
            .contains("virtme.")
    );
    let netns = std::fs::metadata("/proc/self/ns/net").unwrap().ino();
    assert_ne!(netns, std::fs::metadata("/proc/1/ns/net").unwrap().ino());
    assert_ne!(
        netns.to_string(),
        std::env::var("HONK_XDP_PARENT_NETNS").unwrap()
    );
    assert_eq!(netns, std::fs::metadata("/run/netns/dut").unwrap().ino());
    assert!(matches!(
        std::env::var("HONK_CI_VM_LANE").as_deref(),
        Ok("floor" | "recent")
    ));
    assert_eq!(
        std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .unwrap()
            .trim(),
        std::env::var("HONK_CI_EXPECTED_KERNEL").unwrap()
    );
    let budget = honk_netstack::MemoryBudget::new(16 * 1024 * 1024);
    let current = snapshot(1, 1, 2);
    let (projection, _wake, backend) = projection_for_test(Arc::clone(&current));
    let denied = honk_netstack::MemoryBudget::new(1);
    assert!(
        matches!(GatewayDnsBank::new(&denied, [42; 32], projection.structure()), Err(e) if e.kind() == std::io::ErrorKind::OutOfMemory)
    );
    assert_eq!(denied.used(), 0);
    let bank = GatewayDnsBank::new(&budget, [42; 32], projection.structure()).unwrap();
    assert!(!bank.is_open_and_available());
    assert!(projection.activate_gateway_dns(Some(Arc::clone(&bank)), 1, || true));
    let ips: Vec<_> = (1..=17).map(|i| IpAddr::from([192, 0, 2, i])).collect();
    let until = tokio::time::Instant::now() + Duration::from_secs(60);
    projection.submit(Arc::clone(&current), positive("a.test", &ips, until));
    let epoch_for = |ip| {
        bank.maps()
            .epoch(honk_ebpf_common::xdp_gateway::gateway_dns_epoch_shard(
                &LocalAddressKey::from(ip).address,
            ))
    };
    let row = |epoch, ip| {
        bank.maps()
            .lookup(&GatewayDnsKey {
                export_epoch: epoch,
                canonical_dst: LocalAddressKey::from(ip).address,
            })
            .unwrap()
    };
    for ip in &ips[..16] {
        assert_eq!(row(epoch_for(*ip), *ip).unwrap().bitmap.bitmap[0], 1);
    }
    let tail = ips[16];
    let epoch = epoch_for(tail);
    assert!(row(epoch, tail).is_none());
    let lookup = || {
        projection
            .packet_domain_bitmap(tail, &current.matcher, 1)
            .unwrap()
    };
    projection.hot_fill_packet_domain(lookup(), None);
    worker::flush_for_test(&projection, &backend).await;
    assert_eq!(row(epoch, tail).unwrap().bitmap.bitmap[0], 1);
    let stale = lookup();
    projection.submit(Arc::clone(&current), positive("b.test", &[tail], until));
    let conflicting = epoch_for(tail);
    assert!(conflicting > epoch);
    projection.hot_fill_packet_domain(stale, None);
    tokio::time::sleep(Duration::from_millis(260)).await;
    worker::flush_for_test(&projection, &backend).await;
    assert!(row(conflicting, tail).is_none());
    assert!(row(epoch, tail).is_none());
    let next = snapshot(2, 2, 1);
    projection
        .prepare_snapshot_publication()
        .commit(Arc::clone(&next), None);
    assert_eq!(epoch_for(tail), 0);
    assert!(projection.activate_gateway_dns(Some(Arc::clone(&bank)), 2, || true));
    let reopened = epoch_for(tail);
    assert!(reopened > conflicting);
    assert!(!projection.activate_gateway_dns(Some(Arc::clone(&bank)), 1, || true));
    assert_eq!(epoch_for(tail), reopened);
    let stale = projection
        .packet_domain_bitmap(ips[0], &next.matcher, 2)
        .unwrap();
    let fresh_bank = GatewayDnsBank::new(&budget, [43; 32], projection.structure()).unwrap();
    let next = snapshot(3, 2, 1);
    projection
        .prepare_snapshot_publication()
        .commit(Arc::clone(&next), None);
    assert!(projection.activate_gateway_dns(Some(Arc::clone(&fresh_bank)), 3, || true));
    projection.hot_fill_packet_domain(stale, None);
    worker::flush_for_test(&projection, &backend).await;
    assert_eq!(fresh_bank.stats().inserted, 0);
    projection.hot_fill_packet_domain(
        projection
            .packet_domain_bitmap(ips[0], &next.matcher, 3)
            .unwrap(),
        None,
    );
    worker::flush_for_test(&projection, &backend).await;
    assert_eq!(fresh_bank.stats().inserted, 1);
    assert!(!projection.activate_gateway_dns(Some(Arc::clone(&fresh_bank)), 3, || false));
    assert!(!fresh_bank.is_open_and_available());
    drop((fresh_bank, bank, projection));
    assert_eq!(budget.used(), 0);
}
