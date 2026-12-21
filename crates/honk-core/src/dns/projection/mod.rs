use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use honk_ebpf_common::DomainRouting;
use honk_outbound::alive::IpVersion;

use crate::ebpf::DomainProjectionSink;
use crate::routing::{DomainFacts, Router};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProjectionSource {
    #[default]
    Fresh,
    CacheEntry(u64),
    SharedFlight,
}

impl ProjectionSource {
    pub(crate) const fn cache_revision(self) -> Option<u64> {
        match self {
            Self::CacheEntry(revision) => Some(revision),
            Self::Fresh | Self::SharedFlight => None,
        }
    }
}

mod lifecycle {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    pub(super) struct ProjectionLifecycle {
        terminated: AtomicBool,
        termination: tokio::sync::Notify,
    }

    impl ProjectionLifecycle {
        pub(super) fn running() -> Arc<Self> {
            Arc::new(Self {
                terminated: AtomicBool::new(false),
                termination: tokio::sync::Notify::new(),
            })
        }

        pub(super) fn finish(&self) {
            self.terminated.store(true, Ordering::Release);
            self.termination.notify_waiters();
        }

        pub(super) async fn wait(&self) {
            loop {
                let terminated = self.termination.notified();
                if self.terminated.load(Ordering::Acquire) {
                    return;
                }
                terminated.await;
            }
        }
    }

    pub(super) struct TerminationGuard(Arc<ProjectionLifecycle>);

    impl TerminationGuard {
        pub(super) fn new(lifecycle: Arc<ProjectionLifecycle>) -> Self {
            Self(lifecycle)
        }
    }

    impl Drop for TerminationGuard {
        fn drop(&mut self) {
            self.0.finish();
        }
    }

    #[cfg(test)]
    pub(super) struct ProjectionTerminationProbe(Arc<ProjectionLifecycle>);

    #[cfg(test)]
    impl ProjectionTerminationProbe {
        pub(super) fn new(lifecycle: Arc<ProjectionLifecycle>) -> Self {
            Self(lifecycle)
        }

        pub(super) fn is_terminated(&self) -> bool {
            self.0.terminated.load(Ordering::Acquire)
        }

        pub(super) async fn wait(&self) {
            self.0.wait().await;
        }
    }
}
#[cfg(target_os = "linux")]
mod gateway;
#[cfg(target_os = "linux")]
use crate::xdp::gateway::dns::GatewayDnsBank;
#[cfg(target_os = "linux")]
pub(crate) use gateway::GatewayDnsFill;
mod reconcile;
mod state;
mod worker;
#[cfg(test)]
pub(crate) use worker::flush_for_test;

#[cfg(test)]
use lifecycle::ProjectionTerminationProbe;
use lifecycle::{ProjectionLifecycle, TerminationGuard};
use state::DesiredState;

const DEFAULT_DOMAIN_CAPACITY: usize = 10_000;
/// Cache-hit refreshes of an unchanged owner within this window skip the
/// projection fence and state lock, bounding stale recency and TTL shortening.
const CACHE_HIT_COALESCE: Duration = Duration::from_secs(1);

/// Owner state last applied under its committed generation and state lock.
struct CacheHitHint {
    cache_revision: Option<u64>,
    structure: u64,
    generation: u64,
    ips: Box<[IpAddr]>,
    expires_at: tokio::time::Instant,
    applied_at: tokio::time::Instant,
}

#[derive(Debug, Clone)]
pub(crate) struct RoutingProjectionSnapshot {
    generation: u64,
    matcher: Arc<Router>,
}

impl RoutingProjectionSnapshot {
    pub(crate) fn new(generation: u64, matcher: Arc<Router>) -> Self {
        Self {
            generation,
            matcher,
        }
    }

    pub(crate) const fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn bitmap_for(&self, domain: &str) -> Option<DomainFacts> {
        self.matcher.domain_facts(domain)
    }
}

/// A/AAAA results own only their address family; NXDOMAIN clears the name.
#[derive(Debug, Clone, Copy)]
pub(crate) enum ProjectionObservation<'a> {
    Positive {
        domain: &'a str,
        family: IpVersion,
        ips: &'a [IpAddr],
        expires_at: tokio::time::Instant,
        source: ProjectionSource,
    },
    Clear {
        domain: &'a str,
        family: IpVersion,
    },
    ClearName {
        domain: &'a str,
    },
    Retain,
}

#[cfg(test)]
#[derive(Debug, Default)]
struct ProjectionCounters {
    write_failures: AtomicU64,
    map_full: AtomicU64,
    wake_coalesced: AtomicU64,
    evictions: AtomicU64,
    generation_rebuilds: AtomicU64,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ProjectionCounterSnapshot {
    pub(crate) write_failures: u64,
    pub(crate) map_full: u64,
    pub(crate) wake_coalesced: u64,
    pub(crate) evictions: u64,
    pub(crate) generation_rebuilds: u64,
}

pub(crate) struct RoutingProjection {
    state: parking_lot::Mutex<DesiredState>,
    publication_fence: parking_lot::RwLock<()>,
    wake: parking_lot::Mutex<Option<tokio::sync::mpsc::Sender<()>>>,
    wake_pending: AtomicBool,
    #[cfg(test)]
    counters: ProjectionCounters,
    worker: parking_lot::Mutex<Option<tokio::task::JoinHandle<()>>>,
    lifecycle: Arc<ProjectionLifecycle>,
    /// Per-family cache-hit hints, dropped wholesale whenever the owner
    /// structure changes so the store never outgrows the owner set.
    hints: [dashmap::DashMap<Arc<str>, CacheHitHint>; 2],
    structure: Arc<std::sync::atomic::AtomicU64>,
    /// Structure epoch the hint store was last cleared for; written under the
    /// state lock only.
    hints_epoch: AtomicU64,
    /// Woken after every exclusive fence release so contended submissions
    /// wait asynchronously instead of blocking a thread.
    publication_released: tokio::sync::Notify,
}

#[derive(Default)]
pub(crate) struct PacketDomainBitmap {
    pub(crate) bitmap: Option<DomainFacts>,
    #[cfg(target_os = "linux")]
    fill: Option<(Arc<GatewayDnsBank>, GatewayDnsFill)>,
}

#[cfg(target_os = "linux")]
impl PacketDomainBitmap {
    pub(crate) fn has_fill(&self) -> bool {
        self.fill.is_some()
    }
}

fn check_packet_authority(
    state: &DesiredState,
    router: &Router,
    generation: u64,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        state.snapshot.generation() == generation
            && state.snapshot.matcher.policy_fingerprint() == router.policy_fingerprint(),
        "packet DNS projection generation does not match routing authority"
    );
    Ok(())
}

pub(crate) struct PreparedProjectionPublication<'a> {
    projection: &'a RoutingProjection,
    fence: Option<parking_lot::RwLockWriteGuard<'a, ()>>,
}

impl Drop for PreparedProjectionPublication<'_> {
    fn drop(&mut self) {
        // Release before waking so woken submissions can take the fence.
        drop(self.fence.take());
        self.projection.publication_released.notify_waiters();
    }
}

impl PreparedProjectionPublication<'_> {
    /// Only TC pre-fills a kernel map. Reject the entire set rather than
    /// publishing a partial map if given a userspace-only snapshot.
    pub(crate) fn project_kernel(
        &self,
        snapshot: &RoutingProjectionSnapshot,
    ) -> Option<BTreeMap<IpAddr, DomainRouting>> {
        let projected = self.projection.state.lock().project(snapshot);
        projected
            .into_iter()
            .map(|(ip, facts)| Some((ip, facts.kernel()?)))
            .collect()
    }

    pub(crate) fn commit(
        self,
        snapshot: Arc<RoutingProjectionSnapshot>,
        published: Option<BTreeMap<IpAddr, DomainRouting>>,
    ) {
        let mut state = self.projection.state.lock();
        if snapshot.generation() < state.snapshot.generation() {
            return;
        }
        if let Some(published) = published {
            // A reload pre-fills the map outside the incremental worker. Record
            // that exact set, including owners that expired while it loaded.
            state.applied = published;
            state.dirty_ips.clear();
            state.retries.clear();
        }
        #[cfg(target_os = "linux")]
        let previous = state.close_gateway_dns();
        state.update_snapshot(&snapshot);
        drop(state);
        #[cfg(target_os = "linux")]
        drop(previous);
        self.projection.notify_worker();
    }
}

impl RoutingProjection {
    pub(crate) fn spawn<S: DomainProjectionSink + ?Sized + 'static>(
        ebpf: Arc<tokio::sync::RwLock<Box<S>>>,
        snapshot: Arc<RoutingProjectionSnapshot>,
        projects_tc_domain_map: bool,
    ) -> Arc<Self> {
        let (wake, receiver) = tokio::sync::mpsc::channel(1);
        let lifecycle = ProjectionLifecycle::running();
        let state = DesiredState::new(snapshot, DEFAULT_DOMAIN_CAPACITY, projects_tc_domain_map);
        let structure = Arc::clone(&state.structure);
        let projection = Arc::new(Self {
            state: parking_lot::Mutex::new(state),
            publication_fence: parking_lot::RwLock::new(()),
            wake: parking_lot::Mutex::new(Some(wake)),
            wake_pending: AtomicBool::new(false),
            #[cfg(test)]
            counters: ProjectionCounters::default(),
            worker: parking_lot::Mutex::new(None),
            lifecycle: Arc::clone(&lifecycle),
            hints: Default::default(),
            structure,
            hints_epoch: AtomicU64::new(0),
            publication_released: tokio::sync::Notify::new(),
        });
        let guard = TerminationGuard::new(lifecycle);
        let projection_worker = Arc::downgrade(&projection);
        let handle = tokio::spawn(async move {
            let _guard = guard;
            worker::run(projection_worker, receiver, ebpf).await;
        });
        projection.worker.lock().replace(handle);
        projection
    }
    pub(crate) fn prepare_snapshot_publication(&self) -> PreparedProjectionPublication<'_> {
        PreparedProjectionPublication {
            projection: self,
            fence: Some(self.publication_fence.write()),
        }
    }

    #[cfg(test)]
    pub(crate) fn update_snapshot(&self, snapshot: Arc<RoutingProjectionSnapshot>) {
        self.prepare_snapshot_publication().commit(snapshot, None);
    }

    #[cfg(test)]
    pub(crate) fn submit(
        &self,
        snapshot: Arc<RoutingProjectionSnapshot>,
        observation: ProjectionObservation<'_>,
    ) {
        assert!(
            self.try_submit(&|| false, &snapshot, observation),
            "test submission met a held publication fence"
        );
    }

    #[cfg(test)]
    pub(crate) fn project(
        &self,
        snapshot: &RoutingProjectionSnapshot,
    ) -> Vec<(IpAddr, DomainFacts)> {
        self.state.lock().project(snapshot).into_iter().collect()
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn structure(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.structure)
    }

    pub(crate) fn packet_domain_bitmap(
        &self,
        ip: IpAddr,
        router: &Router,
        generation: u64,
    ) -> anyhow::Result<PacketDomainBitmap> {
        let mut state = self.state.lock();
        check_packet_authority(&state, router, generation)?;
        let ip = ip.to_canonical();
        let bitmap = state.bitmap(ip);
        Ok(PacketDomainBitmap {
            #[cfg(target_os = "linux")]
            fill: state.gateway_packet_fill(ip, bitmap.as_ref().and_then(DomainFacts::kernel)),
            bitmap,
        })
    }

    #[cfg(test)]
    pub(crate) fn packet_bitmap(
        &self,
        ip: IpAddr,
        router: &Router,
        generation: u64,
    ) -> anyhow::Result<Option<DomainFacts>> {
        Ok(self.packet_domain_bitmap(ip, router, generation)?.bitmap)
    }

    pub(crate) fn try_submit(
        &self,
        retired: &(dyn Fn() -> bool + Sync),
        snapshot: &Arc<RoutingProjectionSnapshot>,
        observation: ProjectionObservation<'_>,
    ) -> bool {
        self.submit_observation(retired, snapshot, observation, false)
    }

    fn submit_observation(
        &self,
        retired: &(dyn Fn() -> bool + Sync),
        snapshot: &Arc<RoutingProjectionSnapshot>,
        observation: ProjectionObservation<'_>,
        cache_hit: bool,
    ) -> bool {
        #[cfg(target_os = "linux")]
        let mut export = gateway::GatewayFillPlan::NoBank;
        let mut hint = None;
        let submitted = self.try_mutate(retired, snapshot.generation(), |state| {
            if snapshot.generation() != state.snapshot.generation() {
                crate::stats::record_dns_event(crate::stats::DnsStatEvent::ProjectionStaleGeneration);
                return 0;
            }
            let now = tokio::time::Instant::now();
            if matches!(observation, ProjectionObservation::Positive { source: ProjectionSource::SharedFlight, expires_at, .. } if expires_at <= now) {
                return state.observe(ProjectionObservation::Retain, now);
            }
            if let ProjectionObservation::Positive { domain, family, .. } = observation { self.hints[family as usize].remove(domain); }
            let evictions = if cache_hit { state.observe_cache_hit(observation, now) } else { state.observe(observation, now) };
            if let ProjectionObservation::Positive { domain, family, source, .. } = observation {
                #[cfg(target_os = "linux")]
                { export = state.gateway_answer_fills(domain, family, now); }
                if cache_hit && let Some(revision) = source.cache_revision() && let Some((_, owner)) = state.cache_hit_owner(family as usize, domain) && owner.cache_revision == Some(revision) {
                    hint = Some((state.structure.load(Ordering::Acquire), family as usize, domain, revision, owner.expires_at, now));
                }
            }
            evictions
        });
        #[cfg(target_os = "linux")]
        let complete = match export {
            gateway::GatewayFillPlan::NoBank => true,
            gateway::GatewayFillPlan::Unavailable => false,
            gateway::GatewayFillPlan::Ready {
                bank,
                mut rows,
                truncated,
            } => {
                !retired() && self.write_gateway_dns_batch(&bank, &mut rows, retired) && !truncated
            }
        };
        #[cfg(not(target_os = "linux"))]
        let complete = true;
        if complete && let Some((pre, family, domain, revision, expiry, applied_at)) = hint {
            let state = self.state.lock();
            if !retired()
                && self.structure.load(Ordering::Acquire) == pre
                && let Some((name, owner)) = state.cache_hit_owner(family, domain)
                && owner.cache_revision == Some(revision)
                && owner.expires_at == expiry
            {
                if self.hints_epoch.swap(pre, Ordering::Relaxed) != pre {
                    for hints in &self.hints {
                        hints.clear();
                    }
                }
                self.hints[family].insert(
                    Arc::clone(name),
                    CacheHitHint {
                        structure: pre,
                        cache_revision: Some(revision),
                        generation: snapshot.generation(),
                        ips: owner.ips.iter().copied().collect(),
                        expires_at: expiry,
                        applied_at,
                    },
                );
            }
        }
        submitted
    }

    pub(crate) fn try_submit_cache_hit(
        &self,
        retired: &(dyn Fn() -> bool + Sync),
        snapshot: &Arc<RoutingProjectionSnapshot>,
        observation: ProjectionObservation<'_>,
    ) -> bool {
        if retired() {
            return true;
        }
        if let ProjectionObservation::Positive {
            domain,
            family,
            ips,
            expires_at,
            source,
            ..
        } = observation
        {
            let now = tokio::time::Instant::now();
            if self.hints[family as usize].get(domain).is_some_and(|hint| {
                hint.structure == self.structure.load(Ordering::Acquire)
                    && hint.generation == snapshot.generation()
                    && hint.cache_revision.is_some()
                    && hint.cache_revision == source.cache_revision()
                    && now < expires_at
                    && now < hint.expires_at
                    && now.saturating_duration_since(hint.applied_at) < CACHE_HIT_COALESCE
                    && expires_at <= hint.expires_at
                    && expires_at + CACHE_HIT_COALESCE >= hint.expires_at
                    && state::same_address_set(hint.ips.iter(), ips)
            }) {
                return true;
            }
        }
        self.submit_observation(retired, snapshot, observation, true)
    }

    /// Retries a `try_submit*` closure that met a held publication fence,
    /// awaiting each release instead of blocking the thread.
    pub(crate) async fn submit_after_publication(&self, mut submit: impl FnMut() -> bool) {
        loop {
            let released = self.publication_released.notified();
            tokio::pin!(released);
            // Registered before retrying, so a release in between still wakes it.
            released.as_mut().enable();
            if submit() {
                return;
            }
            released.await;
        }
    }

    #[cfg(test)]
    pub(crate) fn counters(&self) -> ProjectionCounterSnapshot {
        ProjectionCounterSnapshot {
            write_failures: self.counters.write_failures.load(Ordering::Relaxed),
            map_full: self.counters.map_full.load(Ordering::Relaxed),
            wake_coalesced: self.counters.wake_coalesced.load(Ordering::Relaxed),
            evictions: self.counters.evictions.load(Ordering::Relaxed),
            generation_rebuilds: self.counters.generation_rebuilds.load(Ordering::Relaxed),
        }
    }

    pub(crate) async fn shutdown(&self, timeout: Duration) {
        #[cfg(target_os = "linux")]
        self.close_gateway_dns();
        self.wake.lock().take();
        let handle = self.worker.lock().take();
        if let Some(mut handle) = handle {
            // A wedged worker must be aborted, never detached: shutdown
            // continues into backend cleanup, and a live worker would keep
            // pushing map writes into the backend being torn down.
            if tokio::time::timeout(timeout, &mut handle).await.is_err() {
                handle.abort();
                let _ = (&mut handle).await;
            }
        } else {
            let _ = tokio::time::timeout(timeout, self.lifecycle.wait()).await;
        }
    }

    fn try_mutate(
        &self,
        retired: &(dyn Fn() -> bool + Sync),
        generation: u64,
        operation: impl FnOnce(&mut DesiredState) -> u64,
    ) -> bool {
        let Some(fence) = self.publication_fence.try_read() else {
            return false;
        };
        let mut state = self.state.lock();
        if retired() {
            return true;
        }
        if generation > state.snapshot.generation() {
            return false;
        }
        let _evicted = operation(&mut state);
        drop(state);
        drop(fence);
        #[cfg(test)]
        self.counters
            .evictions
            .fetch_add(_evicted, Ordering::Relaxed);
        self.notify_worker();
        true
    }

    fn notify_worker(&self) {
        if self.wake_pending.swap(true, Ordering::AcqRel) {
            #[cfg(test)]
            self.counters.wake_coalesced.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let Some(wake) = self.wake.lock().as_ref().cloned() else {
            self.wake_pending.store(false, Ordering::Release);
            return;
        };
        match wake.try_send(()) {
            Ok(()) => {}
            Err(tokio::sync::mpsc::error::TrySendError::Full(())) => {
                #[cfg(test)]
                self.counters.wake_coalesced.fetch_add(1, Ordering::Relaxed);
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(())) => {
                self.wake_pending.store(false, Ordering::Release);
            }
        }
    }

    fn clear_worker_wake(&self) {
        self.wake_pending.store(false, Ordering::Release);
    }

    #[cfg(test)]
    fn termination_probe_for_test(&self) -> ProjectionTerminationProbe {
        ProjectionTerminationProbe::new(Arc::clone(&self.lifecycle))
    }
}

#[cfg(feature = "dns-bench")]
pub(crate) struct ProjectionReplacementBenchmark {
    state: DesiredState,
    domains: Vec<Arc<str>>,
    next: usize,
    ip: IpAddr,
    now: tokio::time::Instant,
}

#[cfg(feature = "dns-bench")]
impl ProjectionReplacementBenchmark {
    /// Observes `domains` round-robin on one shared IP; more names than the
    /// owner capacity make every observation insert one owner and evict another.
    pub(crate) fn new(
        snapshot: Arc<RoutingProjectionSnapshot>,
        domains: Vec<Arc<str>>,
        ip: IpAddr,
    ) -> Self {
        let mut replacement = Self {
            state: DesiredState::new(snapshot, DEFAULT_DOMAIN_CAPACITY, true),
            domains,
            next: 0,
            ip,
            now: tokio::time::Instant::now(),
        };
        for _ in 0..replacement.domains.len().min(DEFAULT_DOMAIN_CAPACITY) {
            replacement.replace();
        }
        replacement
    }

    pub(crate) fn replace(&mut self) -> u64 {
        self.now += Duration::from_millis(1);
        let domain = &self.domains[self.next];
        self.next = (self.next + 1) % self.domains.len();
        self.state.observe(
            ProjectionObservation::Positive {
                domain,
                family: state::family_of(self.ip),
                ips: std::slice::from_ref(&self.ip),
                expires_at: self.now + Duration::from_secs(300),
                source: ProjectionSource::Fresh,
            },
            self.now,
        );
        self.state.sequence
    }
}

impl Drop for RoutingProjection {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        self.state.get_mut().close_gateway_dns();
        self.wake.get_mut().take();
        if let Some(handle) = self.worker.get_mut().take() {
            handle.abort();
        }
    }
}

#[cfg(test)]
mod tests;
