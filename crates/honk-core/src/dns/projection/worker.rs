use std::sync::Arc;
#[cfg(test)]
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::sync::{RwLock, mpsc};
use tokio::time::Instant;

use super::RoutingProjection;
use crate::ebpf::{DomainProjectionSink, maps};

const WARN_INTERVAL: Duration = Duration::from_secs(5);

pub(super) async fn run<S: DomainProjectionSink + ?Sized>(
    projection: std::sync::Weak<RoutingProjection>,
    mut receiver: mpsc::Receiver<()>,
    ebpf: Arc<RwLock<Box<S>>>,
) {
    let mut last_warning = None;
    loop {
        let Some(active) = projection.upgrade() else {
            return;
        };
        let deadline = active.state.lock().next_deadline();
        drop(active);
        let received_wake = match deadline {
            Some(deadline) => {
                tokio::select! {
                    wake = receiver.recv() => {
                        if wake.is_none() {
                            return;
                        }
                        true
                    },
                    () = tokio::time::sleep_until(deadline) => false,
                }
            }
            None => {
                if receiver.recv().await.is_none() {
                    return;
                }
                true
            }
        };
        let Some(active) = projection.upgrade() else {
            return;
        };
        if received_wake {
            active.clear_worker_wake();
        }
        flush(&active, &ebpf, &mut last_warning, || {}).await;
    }
}

async fn flush<S: DomainProjectionSink + ?Sized>(
    projection: &RoutingProjection,
    ebpf: &RwLock<Box<S>>,
    last_warning: &mut Option<Instant>,
    after_snapshot: impl FnOnce(),
) {
    let now = Instant::now();
    #[cfg(target_os = "linux")]
    let gateway;
    let batch = {
        let mut state = projection.state.lock();
        state.expire(now);
        #[cfg(target_os = "linux")]
        {
            gateway = state.gateway_bank.clone();
        }
        state.projects_tc_domain_map.then(|| state.batch(now))
    };
    after_snapshot();
    #[cfg(target_os = "linux")]
    if let Some(bank) = gateway {
        for _ in 0..32 {
            let Some((fill, work)) = bank.take_fill() else {
                break;
            };
            projection.write_gateway_dns_batch(&bank, &mut [Some(fill)], &|| {
                work.as_ref().is_some_and(|w| !w.is_active())
            });
        }
        bank.reclaim();
        if bank.has_fills() {
            projection.notify_worker();
        }
    }
    let Some(batch) = batch else {
        return;
    };
    if batch.sets.is_empty() && batch.removes.is_empty() {
        return;
    }

    let mut successful_sets = Vec::new();
    let mut successful_removes = Vec::new();
    let mut failures = Vec::new();
    let writes_current = {
        let mut backend = ebpf.write().await;
        let publication = projection.publication_fence.read();
        if batch.generation != projection.state.lock().snapshot.generation() {
            drop(publication);
            drop(backend);
            #[cfg(test)]
            projection
                .counters
                .generation_rebuilds
                .fetch_add(1, Ordering::Relaxed);
            crate::stats::record_dns_event(crate::stats::DnsStatEvent::ProjectionStaleGeneration);
            tracing::debug!(
                reason = "generation_changed_before_write",
                "DNS routing projection skipped stale write"
            );
            projection.notify_worker();
            return;
        }
        for set in &batch.sets {
            let key = maps::ip_addr_to_lpm_key(set.ip);
            match backend.set_domain_ip_bitmap(&key, &set.bitmap) {
                Ok(()) => successful_sets.push(*set),
                Err(error) => failures.push((set.ip, error)),
            }
        }
        for remove in &batch.removes {
            let key = maps::ip_addr_to_lpm_key(*remove);
            match backend.remove_domain_ip_bitmap(&key) {
                Ok(()) => successful_removes.push(*remove),
                Err(error) => failures.push((*remove, error)),
            }
        }

        // Keep map writes and their applied accounting under the same generation fence.
        let mut state = projection.state.lock();
        for (ip, _) in &failures {
            state.record_failure(*ip, now);
        }
        state.commit_success(&successful_sets, &successful_removes)
    };
    if !writes_current {
        crate::stats::record_dns_event(crate::stats::DnsStatEvent::ProjectionRetry);
        projection.notify_worker();
    }
    for (_, error) in failures {
        #[cfg(test)]
        projection
            .counters
            .write_failures
            .fetch_add(1, Ordering::Relaxed);
        crate::stats::record_dns_event(crate::stats::DnsStatEvent::ProjectionWriteFailure);
        crate::stats::record_dns_event(crate::stats::DnsStatEvent::ProjectionRetry);
        #[cfg(test)]
        if error.is_map_full() {
            projection.counters.map_full.fetch_add(1, Ordering::Relaxed);
        }
        let should_warn = last_warning.is_none_or(|last| now.duration_since(last) >= WARN_INTERVAL);
        if should_warn {
            let error_kind = if error.is_map_full() {
                "map_full"
            } else {
                "backend_write"
            };
            tracing::warn!(error_kind, "DNS routing projection write failed");
            *last_warning = Some(now);
        }
    }
}

#[cfg(test)]
pub(crate) async fn flush_for_test<S: DomainProjectionSink + ?Sized>(
    projection: &RoutingProjection,
    ebpf: &RwLock<Box<S>>,
) {
    {
        let state = projection.state.lock();
        assert!(
            state.projects_tc_domain_map || state.dirty_ips.is_empty(),
            "userspace backend accumulated TC writes"
        );
    }
    flush(projection, ebpf, &mut None, || {}).await;
}

#[cfg(test)]
pub(super) async fn flush_for_test_after_snapshot<S: DomainProjectionSink + ?Sized>(
    projection: &RoutingProjection,
    ebpf: &RwLock<Box<S>>,
    after_snapshot: impl FnOnce(),
) {
    flush(projection, ebpf, &mut None, after_snapshot).await;
}
