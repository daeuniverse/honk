use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HealthMode {
    Running,
    Stopped,
    Failed,
}

#[derive(Default)]
pub(super) struct HealthControl {
    active: usize,
    loop_running: bool,
    auto_parked: bool,
    failed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HealthCheckError {
    #[error("health checks are stopped")]
    Stopped,
    #[error("health probe capacity exhausted")]
    Busy,
    #[error("health-check drain timed out")]
    DrainTimeout,
    #[error("health-check worker failed")]
    WorkerFailed,
}

/// A captured health generation. Cancellation drops only the supplied I/O future;
/// callers must finish child/transport cleanup outside `run`.
#[derive(Clone, Default)]
pub struct ProbeCancellation {
    pub(crate) score_wave: Option<Arc<crate::group::score::wave::Wave>>,
    mode: Option<tokio::sync::watch::Sender<HealthMode>>,
    automatic: Option<tokio::sync::watch::Sender<bool>>,
    resolver_tasks: Option<Arc<crate::runtime::TaskOwner>>,
    probe_semaphore: Option<Arc<tokio::sync::Semaphore>>,
}

impl ProbeCancellation {
    /// Standalone callers have no control-plane budget. A queued deadline is a local refusal.
    pub async fn acquire_io(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<Option<tokio::sync::SemaphorePermit<'_>>, crate::proxy::PacketRejection> {
        use crate::proxy::PacketRejection::{Cancelled, Capacity};
        if self.is_cancelled() {
            return Err(Cancelled);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(Capacity);
        }
        let Some(gate) = &self.probe_semaphore else {
            return Ok(None);
        };
        let permit = self
            .run(tokio::time::timeout_at(deadline, gate.acquire()))
            .await
            .ok_or(Cancelled)?
            .map_err(|_| Capacity)?
            .map_err(|_| Cancelled)?;
        if self.is_cancelled() {
            return Err(Cancelled);
        }
        Ok(Some(permit))
    }

    pub fn is_cancelled(&self) -> bool {
        self.mode
            .as_ref()
            .is_some_and(|mode| *mode.borrow() != HealthMode::Running)
            || self.automatic.as_ref().is_some_and(|gate| !*gate.borrow())
    }
    pub async fn cancelled(&self) {
        let Some(sender) = self.mode.as_ref() else {
            return std::future::pending().await;
        };
        let mut mode = sender.subscribe();
        if let Some(automatic) = &self.automatic {
            let mut gate = automatic.subscribe();
            tokio::select! {
                _ = gate.wait_for(|enabled| !enabled) => {},
                _ = mode.wait_for(|mode| *mode != HealthMode::Running) => {},
            }
        } else {
            let _ = mode.wait_for(|mode| *mode != HealthMode::Running).await;
        }
    }

    pub fn report_cleanup_failure(&self) {
        if let Some(mode) = &self.mode {
            mode.send_replace(HealthMode::Failed);
        }
    }

    pub async fn run<F: Future>(&self, future: F) -> Option<F::Output> {
        if self.is_cancelled() {
            return None;
        }
        tokio::select! {
            biased;
            result = future => Some(result),
            _ = self.cancelled() => None,
        }
    }

    /// Keep blocking fallback lookups in the health generation, including when
    /// the measured node itself reuses a warm production runtime.
    pub async fn scope_resolution<T>(
        &self,
        future: impl Future<Output = anyhow::Result<T>>,
    ) -> anyhow::Result<T> {
        if let Some(owner) = &self.resolver_tasks {
            return owner.scope(future).await;
        }
        future.await
    }
}

/// Retain through network cleanup and synchronous result publication.
pub struct HealthProbePermit<'a> {
    alive: &'a AliveDialerSet,
    cancel: ProbeCancellation,
}

impl HealthProbePermit<'_> {
    pub fn cancellation(&self) -> ProbeCancellation {
        self.cancel.clone()
    }
}

impl Drop for HealthProbePermit<'_> {
    fn drop(&mut self) {
        self.alive.finish_health_probe();
    }
}

struct ExternalProbePermit(Arc<AliveDialerSet>);

impl Drop for ExternalProbePermit {
    fn drop(&mut self) {
        self.0.finish_health_probe();
    }
}

struct HealthLoopGuard {
    alive: Arc<AliveDialerSet>,
    terminal: bool,
}

impl Drop for HealthLoopGuard {
    fn drop(&mut self) {
        let mut control = self.alive.health_control.lock();
        control.loop_running = false;
        if !self.terminal {
            control.failed = true;
            self.alive.health_mode.send_replace(HealthMode::Stopped);
        }
        self.alive.health_changed.notify_waiters();
    }
}

impl AliveDialerSet {
    pub fn acquire_health_probe(&self) -> Result<HealthProbePermit<'_>, HealthCheckError> {
        self.acquire_health_probe_for(false)
    }

    pub(super) fn acquire_health_probe_for(
        &self,
        automatic: bool,
    ) -> Result<HealthProbePermit<'_>, HealthCheckError> {
        let cancel = self.admit_health_probe(automatic)?;
        Ok(HealthProbePermit {
            alive: self,
            cancel,
        })
    }

    fn admit_health_probe(&self, automatic: bool) -> Result<ProbeCancellation, HealthCheckError> {
        let mut control = self.health_control.lock();
        if control.failed {
            return Err(HealthCheckError::WorkerFailed);
        }
        match *self.health_mode.borrow() {
            HealthMode::Running => {}
            HealthMode::Stopped => return Err(HealthCheckError::Stopped),
            HealthMode::Failed => return Err(HealthCheckError::WorkerFailed),
        }
        if automatic && !*self.auto_probe_enabled.borrow() {
            return Err(HealthCheckError::Stopped);
        }
        control.active += 1;
        Ok(ProbeCancellation {
            score_wave: None,
            mode: Some(self.health_mode.clone()),
            automatic: automatic.then(|| self.auto_probe_enabled.clone()),
            probe_semaphore: Some(Arc::clone(&self.probe_semaphore)),
            resolver_tasks: self.store.health_observations.read().is_some().then(|| {
                let slot = if automatic {
                    &self.auto_resolver_tasks
                } else {
                    &self.health_resolver_tasks
                };
                Arc::clone(
                    slot.lock()
                        .get_or_insert_with(|| Arc::new(crate::runtime::TaskOwner::production())),
                )
            }),
        })
    }

    fn finish_health_probe(&self) {
        let mut control = self.health_control.lock();
        control.active -= 1;
        control.failed |= std::thread::panicking();
        self.health_changed.notify_waiters();
    }

    /// The closure owns measurement, cleanup and publication. Dropping the
    /// response future does not abandon the registered job.
    pub async fn run_external_probe<T, F>(
        self: &Arc<Self>,
        make: impl FnOnce(ProbeCancellation) -> F + Send + 'static,
    ) -> Result<T, HealthCheckError>
    where
        T: Send + 'static,
        F: Future<Output = T> + Send + 'static,
    {
        let cancel = self.admit_health_probe(false)?;
        let permit = ExternalProbePermit(Arc::clone(self));
        let (reply, receive) = tokio::sync::oneshot::channel();
        {
            let mut tasks = self.external_probes.lock();
            while let Some(result) = tasks.try_join_next() {
                if result.is_err() {
                    cancel.report_cleanup_failure();
                }
            }
            if tasks.len() >= 10 {
                return Err(HealthCheckError::Busy);
            }
            tasks.spawn(async move {
                let result = if cancel.is_cancelled() {
                    Err(HealthCheckError::Stopped)
                } else {
                    Ok(make(cancel).await)
                };
                drop(permit);
                let _ = reply.send(result);
            });
        }
        receive.await.map_err(|_| HealthCheckError::WorkerFailed)?
    }

    /// Park autonomous work without closing explicit measurement admission.
    pub async fn set_auto_probe_enabled(&self, enabled: bool) {
        self.auto_probe_enabled.send_if_modified(|old| {
            let changed = *old != enabled;
            *old = enabled;
            changed
        });
        if enabled {
            return;
        }
        loop {
            let changed = self.health_changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            {
                let control = self.health_control.lock();
                if !control.loop_running || control.auto_parked {
                    break;
                }
            }
            changed.await;
        }
        self.join_auto_resolvers().await;
    }

    async fn join_auto_resolvers(&self) {
        let owner = self.auto_resolver_tasks.lock().take();
        if let Some(owner) = owner {
            owner.close().await;
            if owner.has_failed() {
                self.health_worker_failed();
            }
        }
    }

    /// Terminal stop; the caller still joins the retained health-loop handle.
    pub async fn shutdown_health_checks(&self) -> Result<(), HealthCheckError> {
        self.close_health_admission();
        let result = self.wait_health_drained().await;
        let retired_prober = self.route_http_prober.write().take();
        drop(retired_prober);
        result
    }

    fn close_health_admission(&self) {
        let _control = self.health_control.lock();
        let closed = self.health_mode.send_if_modified(|mode| {
            if *mode != HealthMode::Running {
                return false;
            }
            *mode = HealthMode::Stopped;
            true
        });
        if closed {
            self.advance_probe_epoch();
        }
    }

    async fn wait_health_drained(&self) -> Result<(), HealthCheckError> {
        let drain = async {
            loop {
                let changed = self.health_changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                let drained = {
                    let control = self.health_control.lock();
                    control.active == 0
                        && !control.loop_running
                        && self.external_probes.lock().is_empty()
                };
                if drained {
                    {
                        self.join_auto_resolvers().await;
                        let owner = self.health_resolver_tasks.lock().clone();
                        if let Some(owner) = owner {
                            owner.close().await;
                            if owner.has_failed() {
                                self.health_worker_failed();
                            }
                        }
                    }
                    let control = self.health_control.lock();
                    return if control.failed || *self.health_mode.borrow() == HealthMode::Failed {
                        Err(HealthCheckError::WorkerFailed)
                    } else {
                        Ok(())
                    };
                }
                tokio::select! {
                    _ = &mut changed => {}
                    result = std::future::poll_fn(|cx| {
                        let mut tasks = self.external_probes.lock();
                        if tasks.is_empty() {
                            std::task::Poll::Pending
                        } else {
                            tasks.poll_join_next(cx)
                        }
                    }) => {
                        if matches!(result, Some(Err(_))) {
                            self.health_worker_failed();
                        }
                    }
                }
            }
        };
        tokio::pin!(drain);
        match tokio::time::timeout(Duration::from_secs(5), &mut drain).await {
            Ok(result) => result,
            Err(_) => {
                // A missed deadline is failure, not permission to detach blocking cleanup.
                drain.await?;
                Err(HealthCheckError::DrainTimeout)
            }
        }
    }

    fn health_worker_failed(&self) {
        self.health_control.lock().failed = true;
        self.health_mode.send_replace(HealthMode::Stopped);
        self.health_changed.notify_waiters();
    }
    pub async fn run_health_check_cycle(self: &Arc<Self>, timeout: Duration) {
        self.run_health_check_cycle_concurrent(timeout, 1).await;
    }

    async fn run_probe_batch<F>(
        self: &Arc<Self>,
        nodes: impl Iterator<Item = F> + Send,
        timeout: Duration,
        concurrency: usize,
        score_only: bool,
        cancel: &ProbeCancellation,
    ) where
        F: Future<Output = ()> + Send + 'static,
    {
        let concurrency = concurrency.max(1);
        let route_prober = (!score_only)
            .then(|| self.route_http_prober.read().clone())
            .flatten();
        // A sweep stays bounded even if earlier misses become due again
        // while the other slots drain.
        let mut route_budget = route_prober.as_ref().map_or(0, |_| concurrency);
        let mut prefer_route = true;
        let mut nodes = nodes.peekable();
        let mut workers = tokio::task::JoinSet::new();
        loop {
            while workers.len() < concurrency && !cancel.is_cancelled() {
                if route_budget > 0 && (prefer_route || nodes.peek().is_none()) {
                    if let Some(prober) = route_prober.as_ref()
                        && let Some(ticket) = self.take_route_probe()
                    {
                        let deadline = tokio::time::Instant::now() + timeout;
                        let this = Arc::clone(self);
                        let prober = Arc::clone(prober);
                        let cancel = cancel.clone();
                        workers.spawn(async move {
                            this.probe_failed_route(prober.as_ref(), ticket, deadline, cancel)
                                .await;
                        });
                        route_budget -= 1;
                        prefer_route = false;
                        continue;
                    }
                    route_budget = 0;
                }
                let Some(node) = nodes.next() else {
                    break;
                };
                workers.spawn(node);
                prefer_route = true;
            }
            match workers.join_next().await {
                Some(Ok(())) => {}
                Some(Err(_)) => self.health_worker_failed(),
                None => break,
            }
        }
    }

    /// Revisit failed routes and dead protocol families between full cycles.
    /// The delay between configured health sweeps need not delay recovery.
    #[cfg(test)]
    pub(crate) async fn run_recovery_check_cycle_concurrent(
        self: &Arc<Self>,
        timeout: Duration,
        concurrency: usize,
    ) {
        self.run_recovery_cycle(timeout, concurrency, false).await;
    }

    async fn run_recovery_cycle(
        self: &Arc<Self>,
        timeout: Duration,
        concurrency: usize,
        automatic: bool,
    ) {
        let Ok(permit) = self.acquire_health_probe_for(automatic) else {
            return;
        };
        let nodes: Vec<_> = self
            .registered
            .read()
            .nodes
            .iter()
            .map(|(id, node)| (*id, Arc::clone(node)))
            .collect();
        let mut cancel = permit.cancellation();
        let wave = self.open_score_wave(false);
        cancel.score_wave = Some(wave.clone());

        // Suspended nodes only recover when an owning idle automatic group has
        // no alive recovery leaf left on `(Tcp, V4)` or `(DataUdp, V4)` (TC
        // ignores DnsUdp and allows V6→V4 fallback, never V4→V6).
        let due = nodes.into_iter().filter_map(|(id, registration)| {
            let suspended = self.is_probe_suspended(id);
            let tcp_due = if suspended {
                self.needs_idle_recovery(id, ProbeDomain::Tcp)
                    && !self.store.is_alive_for(id, ProbeDomain::Tcp, IpVersion::V4)
                    && self.should_probe(id, ProbeDomain::Tcp, IpVersion::V4)
            } else {
                [IpVersion::V4, IpVersion::V6].into_iter().any(|ipver| {
                    !self.store.is_alive_for(id, ProbeDomain::Tcp, ipver)
                        && self.should_probe(id, ProbeDomain::Tcp, ipver)
                })
            };
            let udp_due = wave.recovering(id)
                || if suspended {
                    self.needs_idle_recovery(id, ProbeDomain::DataUdp)
                        && !self
                            .store
                            .is_alive_for(id, ProbeDomain::DataUdp, IpVersion::V4)
                        && self.should_probe(id, ProbeDomain::DataUdp, IpVersion::V4)
                } else {
                    [ProbeDomain::DataUdp, ProbeDomain::DnsUdp]
                        .into_iter()
                        .any(|domain| {
                            [IpVersion::V4, IpVersion::V6].into_iter().any(|ipver| {
                                !self.store.is_alive_for(id, domain, ipver)
                                    && self.should_probe(id, domain, ipver)
                            })
                        })
                };
            if !tcp_due && !udp_due {
                return None;
            }
            let this = self.clone();
            let cancel = cancel.clone();
            Some(async move {
                if tcp_due {
                    this.probe_node_in(id, timeout, &cancel).await;
                }
                if udp_due {
                    this.probe_udp_in(
                        id,
                        UdpProbeDomains::BOTH,
                        timeout,
                        Some(registration),
                        cancel,
                    )
                    .await;
                }
            })
        });
        self.run_probe_batch(due, timeout, concurrency, false, &cancel)
            .await;
        if !cancel.is_cancelled() {
            self.run_custom_url_sweep(
                CustomUrlSweep::RecoveryOnly { concurrency },
                timeout,
                &cancel,
            )
            .await;
        }
        if !cancel.is_cancelled() {
            wave.publish(&self.check_url.read(), Instant::now());
        }
    }

    async fn run_custom_url_sweep(
        self: &Arc<Self>,
        scope: CustomUrlSweep<'_>,
        timeout: Duration,
        cancel: &ProbeCancellation,
    ) {
        if cancel.is_cancelled() {
            return;
        }
        let group_urls: Vec<(String, String)> = match scope {
            CustomUrlSweep::GroupWoken { group, .. } => {
                let Some(url) = self.group_check_urls.read().get(group).cloned() else {
                    return;
                };
                vec![(group.to_owned(), url)]
            }
            CustomUrlSweep::FullCycle { .. }
            | CustomUrlSweep::RecoveryOnly { .. }
            | CustomUrlSweep::NodeTriggered { .. } => self.group_check_urls(),
        };
        if group_urls.is_empty() {
            return;
        }

        let native_epoch = self.health_epoch();
        let now = Instant::now();
        let mut join_set = tokio::task::JoinSet::new();

        for (group, url) in group_urls {
            if cancel.is_cancelled() {
                break;
            }
            let members = self.url_members_for(&group);
            if members.is_empty() {
                continue;
            }
            match scope {
                CustomUrlSweep::RecoveryOnly { .. }
                    if members
                        .iter()
                        .all(|member| self.is_alive_for_url(&member.tag, &url)) =>
                {
                    continue;
                }
                CustomUrlSweep::NodeTriggered { node_id }
                    if !members.iter().any(|member| member.leaf == node_id) =>
                {
                    continue;
                }
                _ => {}
            }
            let idle = self.is_group_idle(&group);
            let pinned = match scope {
                CustomUrlSweep::FullCycle { .. } => {
                    idle.then(|| self.pinned_url_members_for(&group))
                }
                CustomUrlSweep::RecoveryOnly { .. }
                | CustomUrlSweep::NodeTriggered { .. }
                | CustomUrlSweep::GroupWoken { .. } => {
                    let all_dead = !members
                        .iter()
                        .any(|member| self.is_alive_for_url(&member.tag, &url));
                    (idle && !all_dead).then(|| self.pinned_url_members_for(&group))
                }
            };
            if pinned.as_ref().is_some_and(HashSet::is_empty) {
                if matches!(scope, CustomUrlSweep::FullCycle { .. }) {
                    tracing::trace!(
                        "Skipping custom-URL health checks for idle group '{}'",
                        group
                    );
                }
                continue;
            }
            for member in members {
                if cancel.is_cancelled() {
                    break;
                }
                if let CustomUrlSweep::FullCycle { score_only, .. } = scope
                    && if score_only {
                        !cancel
                            .score_wave
                            .as_ref()
                            .is_some_and(|w| w.demands_custom(&group, member.leaf))
                    } else {
                        cancel
                            .score_wave
                            .as_ref()
                            .is_some_and(|w| !w.custom(&group, member.leaf))
                            && !self.selected_nodes.read().contains(&member.leaf)
                    }
                {
                    continue;
                }
                if pinned
                    .as_ref()
                    .is_some_and(|pins| !pins.contains(&member.tag))
                {
                    continue;
                }
                match scope {
                    CustomUrlSweep::FullCycle { .. } => {
                        if !self.should_probe_url(&member.tag, &url) {
                            continue;
                        }
                    }
                    CustomUrlSweep::RecoveryOnly { .. } => {
                        if self.is_alive_for_url(&member.tag, &url)
                            || !self.should_probe_url(&member.tag, &url)
                        {
                            continue;
                        }
                    }
                    CustomUrlSweep::NodeTriggered { node_id } => {
                        if member.leaf != node_id {
                            continue;
                        }
                        if let Some(state) = self
                            .store
                            .url_states
                            .write()
                            .get_mut(&(member.tag.clone(), url.clone()))
                        {
                            state.cooldown_until = now;
                        }
                    }
                    CustomUrlSweep::GroupWoken { .. } => {
                        if let Some(state) = self
                            .store
                            .url_states
                            .write()
                            .get_mut(&(member.tag.clone(), url.clone()))
                        {
                            state.cooldown_until = now;
                        }
                    }
                }
                if let Some(width) = scope.concurrency() {
                    if join_set.len() >= width.max(1)
                        && join_set.join_next().await.is_some_and(|r| r.is_err())
                    {
                        self.health_worker_failed();
                    }
                    let this = Arc::clone(self);
                    let url = url.clone();
                    let cancel = cancel.clone();
                    join_set.spawn(async move {
                        this.probe_url_in(
                            &member.tag,
                            member.leaf,
                            &url,
                            timeout,
                            member.native.zip(native_epoch),
                            &cancel,
                        )
                        .await;
                    });
                } else {
                    self.probe_url_in(
                        &member.tag,
                        member.leaf,
                        &url,
                        timeout,
                        member.native.zip(native_epoch),
                        cancel,
                    )
                    .await;
                }
            }
        }
        while let Some(result) = join_set.join_next().await {
            if result.is_err() {
                self.health_worker_failed();
            }
        }
    }

    async fn probe_woken_custom_url_group(
        self: &Arc<Self>,
        group: &str,
        timeout: Duration,
        automatic: bool,
    ) {
        let Ok(permit) = self.acquire_health_probe_for(automatic) else {
            return;
        };
        let cancel = permit.cancellation();
        self.run_custom_url_sweep(
            CustomUrlSweep::GroupWoken {
                group,
                concurrency: self.probe_limit,
            },
            timeout,
            &cancel,
        )
        .await;
    }
    ///
    /// Node and route work share available slots (default 10). TCP backoff
    /// does not gate the shared UDP probe; emergency TCP probes retain their
    /// own bounded worker set.
    pub async fn run_health_check_cycle_concurrent(
        self: &Arc<Self>,
        timeout: Duration,
        concurrency: usize,
    ) {
        self.run_cycle_for(timeout, concurrency, false, false).await;
    }

    #[cfg(test)]
    pub(super) async fn run_cycle(
        self: &Arc<Self>,
        timeout: Duration,
        concurrency: usize,
        score_only: bool,
    ) {
        self.run_cycle_for(timeout, concurrency, score_only, false)
            .await;
    }

    async fn run_cycle_for(
        self: &Arc<Self>,
        timeout: Duration,
        concurrency: usize,
        score_only: bool,
        automatic: bool,
    ) {
        let Ok(permit) = self.acquire_health_probe_for(automatic) else {
            return;
        };
        let mut cancel = permit.cancellation();
        let wave = self.open_score_wave(true);
        cancel.score_wave = Some(wave.clone());
        if !score_only || self.check_url_ips.read().is_empty() {
            self.refresh_check_ips_in(&cancel).await;
        }

        let nodes: Vec<_> = self
            .registered
            .read()
            .nodes
            .iter()
            .map(|(id, node)| (*id, Arc::clone(node)))
            .collect();
        let has_registered_nodes = !nodes.is_empty();

        let due = nodes.into_iter().filter_map(|(id, registration)| {
            if self.is_probe_suspended(id) && !wave.recovering(id) {
                tracing::trace!("Skipping health check for '{}' (groups idle)", id);
                return None;
            }
            // Stopped nodes are probed too — on their slow max_cooldown
            // cadence — so recovery stays reachable (see `should_probe`).
            let fixed = !score_only && self.selected_nodes.read().contains(&id);
            let wanted = |net| {
                if score_only {
                    wave.demands(id, net)
                } else {
                    fixed || wave.wants(id, net)
                }
            };
            let udp_due = wanted(crate::group::SelectionNetwork::Udp);
            let tcp_due = wanted(crate::group::SelectionNetwork::Tcp)
                && self.should_probe(id, ProbeDomain::Tcp, IpVersion::V4);
            if !tcp_due && !udp_due {
                return None;
            }
            let this = self.clone();
            let cancel = cancel.clone();
            let recovery = wave.recovering(id);
            Some(async move {
                if tcp_due {
                    this.probe_node_in(id, timeout, &cancel).await;
                }
                // Keep UDP backoff independent of TCP, including after waiting
                // for the TCP probe. Deep backoff retains its capped cadence.
                if recovery || udp_due && this.should_probe(id, ProbeDomain::DataUdp, IpVersion::V4)
                {
                    this.probe_udp_in(
                        id,
                        UdpProbeDomains::BOTH,
                        timeout,
                        Some(registration),
                        cancel,
                    )
                    .await;
                }
            })
        });
        self.run_probe_batch(due, timeout, concurrency, score_only, &cancel)
            .await;
        if !has_registered_nodes || cancel.is_cancelled() {
            return;
        }
        // Per-group custom check URLs (sing-box urltest `url` option):
        // probe each group's members against its own target. Members are
        // (tag, leaf) pairs resolved fresh every cycle — for a sub-group
        // member the probe dials its CURRENT pick, and the result is
        // recorded under the sub-group's tag (sing-box RealTag semantics),
        // so nested groups rank correctly even as sub-picks change.
        self.run_custom_url_sweep(
            CustomUrlSweep::FullCycle {
                concurrency,
                score_only,
            },
            timeout,
            &cancel,
        )
        .await;
        if !cancel.is_cancelled() {
            wave.publish(&self.check_url.read(), Instant::now());
        }
    }
    pub fn spawn_health_check_loop(
        self: &Arc<Self>,
        interval: Duration,
        timeout: Duration,
    ) -> tokio::task::JoinHandle<()> {
        let concurrency = self.probe_limit;
        let mut control = self.health_control.lock();
        assert!(!control.loop_running, "health loop already running");
        let trigger_rx = self
            .take_trigger_rx()
            .expect("health trigger receiver owned");
        control.loop_running = true;
        let mode = self.health_mode.subscribe();
        let automatic = self.auto_probe_enabled.subscribe();
        let owner = HealthLoopGuard {
            alive: Arc::clone(self),
            terminal: false,
        };
        drop(control);
        let this = Arc::clone(self);
        tokio::spawn(this.run_health_check_loop(
            interval,
            timeout,
            concurrency,
            trigger_rx,
            mode,
            automatic,
            owner,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_health_check_loop(
        self: Arc<Self>,
        interval: Duration,
        timeout: Duration,
        concurrency: usize,
        mut trigger_rx: tokio::sync::mpsc::Receiver<Uuid>,
        mut mode: tokio::sync::watch::Receiver<HealthMode>,
        mut automatic: tokio::sync::watch::Receiver<bool>,
        mut owner: HealthLoopGuard,
    ) {
        let this = self;
        let mut emergency_workers = tokio::task::JoinSet::new();
        let stagger_max = std::cmp::min(interval / 4, Duration::from_secs(5));
        let jitter =
            Duration::from_millis(rand::random::<u64>() % stagger_max.as_millis().max(1) as u64);
        let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + jitter, interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let recovery_interval = interval.min(this.base_cooldown).max(Duration::from_secs(1));
        let mut recovery_ticker = tokio::time::interval_at(
            tokio::time::Instant::now() + recovery_interval,
            recovery_interval,
        );
        recovery_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut was_recovering = false;
        loop {
            if *mode.borrow_and_update() != HealthMode::Running {
                while let Some(result) = emergency_workers.join_next().await {
                    if result.is_err() {
                        this.health_worker_failed();
                    }
                }
                owner.terminal = true;
                drop(owner);
                return;
            }
            if !*automatic.borrow_and_update() {
                while let Some(result) = emergency_workers.join_next().await {
                    if result.is_err() {
                        this.health_worker_failed();
                    }
                }
                this.health_control.lock().auto_parked = true;
                this.health_changed.notify_waiters();
                tokio::select! {
                    _ = mode.changed() => {},
                    _ = automatic.changed() => {},
                }
                this.health_control.lock().auto_parked = false;
                was_recovering = false;
                ticker.reset_immediately();
                recovery_ticker.reset();
                continue;
            }
            while emergency_workers.len() < concurrency {
                let Some(group) = this.take_pending_url_group_wake() else {
                    break;
                };
                let this = Arc::clone(&this);
                emergency_workers.spawn(async move {
                    this.probe_woken_custom_url_group(&group, timeout, true)
                        .await;
                });
            }
            // Pin and enable before checking recovery state so a concurrent death transition
            // cannot slip between the check and parking in `select!`.
            let health_wake = this.health_changed.notified();
            tokio::pin!(health_wake);
            health_wake.as_mut().enable();
            let need_recovery = this.has_recovery_work();
            if need_recovery && !was_recovering {
                recovery_ticker.reset();
            }
            was_recovering = need_recovery;
            tokio::select! {
                biased;
                _ = mode.changed() => {}
                _ = automatic.changed() => {},
                Some(result) = emergency_workers.join_next(), if !emergency_workers.is_empty() => {
                    if result.is_err() {
                        this.health_worker_failed();
                    }
                }
                _ = this.url_group_wake_notify.notified(), if emergency_workers.len() < concurrency => {}
                node = trigger_rx.recv(), if emergency_workers.len() < concurrency => {
                    if let Some(id) = node {
                        {
                            let mut states = this.store.states.write();
                            // The emergency probe runs TCP only; UDP
                            // backoff stays with the UDP domains.
                            if let Some(entry) = states.get_mut(&id) {
                                for ipver in [IpVersion::V4, IpVersion::V6] {
                                    entry[alive_index(ProbeDomain::Tcp, ipver)]
                                        .cooldown_until = Instant::now();
                                }
                            }
                        }
                        let this = Arc::clone(&this);
                        emergency_workers.spawn(async move {
                            if let Ok(permit) = this.acquire_health_probe_for(true) {
                                let cancel = permit.cancellation();
                                this.probe_node_in(id, timeout, &cancel).await;
                                if this.take_trigger_custom_urls(id) {
                                    this.run_custom_url_sweep(
                                        CustomUrlSweep::NodeTriggered { node_id: id },
                                        timeout,
                                        &cancel,
                                    )
                                    .await;
                                }
                            }
                            this.finish_trigger_probe(id);
                        });
                    }
                }
                _ = this.score_wake.notified() => {
                    this.run_cycle_for(timeout, concurrency, true, true).await;
                }
                _ = ticker.tick() => {
                    this.run_cycle_for(timeout, concurrency, false, true).await;
                }
                _ = recovery_ticker.tick(), if need_recovery => {
                    this.run_recovery_cycle(timeout, concurrency, true).await;
                }
                _ = &mut health_wake, if !need_recovery => {}
            }
        }
    }
}

#[derive(Clone, Copy)]
enum CustomUrlSweep<'a> {
    FullCycle {
        concurrency: usize,
        score_only: bool,
    },
    RecoveryOnly {
        concurrency: usize,
    },
    NodeTriggered {
        node_id: Uuid,
    },
    GroupWoken {
        group: &'a str,
        concurrency: usize,
    },
}

impl CustomUrlSweep<'_> {
    const fn concurrency(self) -> Option<usize> {
        match self {
            Self::FullCycle { concurrency, .. }
            | Self::RecoveryOnly { concurrency }
            | Self::GroupWoken { concurrency, .. } => Some(concurrency),
            Self::NodeTriggered { .. } => None,
        }
    }
}

#[cfg(test)]
mod tests;
