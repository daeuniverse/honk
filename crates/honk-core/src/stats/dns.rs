use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};

macro_rules! define_dns_stats {
    ($($old:ident => $counter:ident,)+ ; $($event:ident => $field:ident,)+) => {
        define_dns_stats! { $($old => $counter,)+ $($event => $field,)+ }

        pub(crate) fn record_pipeline_events(events: &honk_dns::outcome::Events) {
            $(if events.$field != 0 {
                DNS_STATS.counter(DnsStatEvent::$event).fetch_add(events.$field.into(), Ordering::Relaxed);
            })+
        }
    };
    ($($event:ident => $field:ident,)+) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(crate) enum DnsStatEvent {
            $($event,)+
        }

        #[derive(Default)]
        struct DnsStats {
            $($field: AtomicU64,)+
        }

        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
        #[cfg_attr(
            not(any(
                test,
                feature = "dns-bench",
                feature = "clash-api",
                feature = "native-api"
            )),
            expect(dead_code, reason = "DNS statistics need an API or benchmark consumer")
        )]
        pub(crate) struct DnsStatsSnapshot {
            $(pub(crate) $field: u64,)+
        }

        impl DnsStats {
            fn counter(&self, event: DnsStatEvent) -> &AtomicU64 {
                match event {
                    $(DnsStatEvent::$event => &self.$field,)+
                }
            }

            // Independent monotonic counters: concurrent records may appear between loads.
            // A best-effort scrape does not establish cross-counter invariants.
            fn snapshot(&self) -> DnsStatsSnapshot {
                DnsStatsSnapshot { $($field: self.$field.load(Ordering::Relaxed),)+ }
            }
        }

        #[cfg(any(test, feature = "native-api"))]
        impl DnsStatsSnapshot {
            pub(crate) const fn delta(self, earlier: Self) -> Self {
                Self { $($field: self.$field.saturating_sub(earlier.$field),)+ }
            }
        }
    };
}

define_dns_stats! {
    CacheHit => cache_hit,
    CacheMiss => cache_miss,
    CacheStale => cache_stale,
    SingleflightCancel => singleflight_cancel,
    SingleflightRetry => singleflight_retry,
    SingleflightRejected => singleflight_rejected,
    SingleflightAmplificationAvoided => singleflight_amplification_avoided,
    PersistenceDrop => persistence_drop,
    PersistenceFlushFailure => persistence_flush_failure,
    RuntimeRetirementTimeout => runtime_retirement_timeout,
    RuntimeForcedClose => runtime_forced_close,
    TransportInit => transport_init,
    TransportReset => transport_reset,
    SocketAdmissionRefused => socket_admission_refused,
    SocketAdmissionTimeout => socket_admission_timeout,
    ProxyAdmissionTimeout => proxy_admission_timeout,
    PressureRetiredUdpPool => pressure_retired_udp_pool,
    PressureRetiredTransport => pressure_retired_transport,
    ProjectionStaleGeneration => projection_stale_generation,
    ProjectionWriteFailure => projection_write_failure,
    ProjectionRetry => projection_retry,
    OutcomePositive => outcome_positive,
    OutcomeNodata => outcome_nodata,
    OutcomeNxdomain => outcome_nxdomain,
    OutcomeServfail => outcome_servfail,
    OutcomeRejected => outcome_rejected,
    OutcomeError => outcome_error,
    PersistenceOversizeDropped => persistence_oversize_dropped,
    ;
    ExchangeBudgetExceeded => exchange_budget_exceeded,
    ParallelLoserCancelled => parallel_loser_cancelled,
    FallbackHedged => fallback_hedged,
    SwrRefreshDropped => swr_refresh_dropped,
    SwrRefreshFailed => swr_refresh_failed,
    NodeHostLookupFailed => node_host_lookup_failed,
    CacheBypassed => cache_bypassed,
    ProjectionSuppressed => projection_suppressed,
}

static DNS_STATS: LazyLock<DnsStats> = LazyLock::new(DnsStats::default);

impl DnsStats {
    fn record(&self, event: DnsStatEvent) {
        self.counter(event).fetch_add(1, Ordering::Relaxed);
    }
}

pub(crate) fn record_dns_event(event: DnsStatEvent) {
    DNS_STATS.record(event);
}

#[cfg_attr(
    not(any(
        test,
        feature = "dns-bench",
        feature = "clash-api",
        feature = "native-api"
    )),
    expect(dead_code, reason = "DNS statistics need an API or benchmark consumer")
)]
pub(crate) fn dns_snapshot() -> DnsStatsSnapshot {
    DNS_STATS.snapshot()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::{DnsStatEvent, DnsStats};

    #[test]
    fn record_increments_only_the_selected_counter() {
        let stats = DnsStats::default();
        let before = stats.snapshot();

        stats.record(DnsStatEvent::CacheHit);

        let delta = stats.snapshot().delta(before);
        assert_eq!(delta.cache_hit, 1);
        assert_eq!(delta.cache_miss, 0);
    }

    #[test]
    fn concurrent_records_are_monotonic_without_cross_counter_coherence() {
        const WRITERS: u64 = 4;
        const WRITES_PER_THREAD: u64 = 25_000;

        let stats = Arc::new(DnsStats::default());
        let writers: Vec<_> = (0..WRITERS)
            .map(|_| {
                let stats = Arc::clone(&stats);
                std::thread::spawn(move || {
                    for _ in 0..WRITES_PER_THREAD {
                        stats.record(DnsStatEvent::CacheHit);
                    }
                })
            })
            .collect();

        let mut earlier = stats.snapshot().cache_hit;
        for _ in 0..100 {
            let current = stats.snapshot().cache_hit;
            assert!(current >= earlier);
            earlier = current;
        }
        for writer in writers {
            writer.join().expect("writer");
        }

        let snapshot = stats.snapshot();
        assert_eq!(snapshot.cache_hit, WRITERS * WRITES_PER_THREAD);
        assert_eq!(snapshot.cache_miss, 0);
    }
}
