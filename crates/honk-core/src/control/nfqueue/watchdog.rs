use super::*;

pub(super) struct CleanupGuard<'a>(&'a PendingUdpVerdicts);

impl Drop for CleanupGuard<'_> {
    fn drop(&mut self) {
        if self.0.active_cleanups.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.empty.notify_waiters();
        }
    }
}

impl PendingUdpVerdicts {
    pub(super) fn enter_cleanup(&self) -> CleanupGuard<'_> {
        self.active_cleanups.fetch_add(1, Ordering::Relaxed);
        CleanupGuard(self)
    }

    pub(super) fn retire_staged_flow(
        &self,
        identity: PendingUdpIdentity,
        verdicts: VecDeque<HeldVerdict>,
    ) {
        self.drop_many(verdicts, DropOutcome::Cancel);
        self.endpoints.retire_staged_identity(
            identity.scope,
            identity.client(),
            identity.destination(),
            identity.owner.token,
            identity.endpoint_generation,
        );
    }

    pub(super) fn retire_pending_batch(
        &self,
        backend: &mut dyn crate::ebpf::PolicyBackend,
        requests: &[crate::ebpf::RetireRequest<'_>],
    ) -> Result<Vec<crate::ebpf::RetireOutcome>, PendingUdpDecisionError> {
        let backend = backend
            .tc_mut()
            .map_err(|error| self.fatal_error("retire pending flow", format!("{error:#}")))?;
        let mut outcomes = vec![crate::ebpf::RetireOutcome::NotRun; requests.len()];
        blocking_section(|| backend.retire_batch(requests, &mut outcomes)).map_err(|error| {
            self.fatal_error("retire pending flow", format!("{:#}", error.source))
        })?;
        Ok(outcomes)
    }

    pub(super) fn classify_retire_outcome(
        &self,
        outcome: crate::ebpf::RetireOutcome,
        is_flow: bool,
    ) -> Result<(), PendingUdpDecisionError> {
        use crate::ebpf::RetireOutcome::{ConnRetired, Done, NotRun};
        use UdpDecisionCommitResult::*;
        match outcome {
            ConnRetired | Done(Applied | Missing | Superseded) => Ok(()),
            Done(TokenMismatch) => {
                self.record_commit_mismatch(TokenMismatch);
                Err(PendingUdpDecisionError::StaleIdentity)
            }
            Done(StateMismatch) if is_flow => Err(self.fatal_error(
                "abort pending flow",
                "backend left Pending while retaining a non-pending token state".into(),
            )),
            Done(StateMismatch) => Ok(()),
            NotRun => Err(self.fatal_error(
                "retire pending flow",
                "backend omitted retirement outcome".into(),
            )),
        }
    }

    async fn retire_cleanup_batch(
        &self,
        batch: &[CleanupRequest],
        blocking: bool,
    ) -> Option<(Vec<CleanupRequest>, Vec<(CleanupRequest, Arc<FlowCell>)>)> {
        let mut backend = if blocking {
            self.ebpf.write().await
        } else {
            self.ebpf.try_write().ok()?
        };
        let _cleanup = self.enter_cleanup();
        let (mut settled, mut armed) = (Vec::with_capacity(batch.len()), Vec::new());
        let (mut items, mut requests) = (
            Vec::with_capacity(batch.len()),
            Vec::with_capacity(batch.len()),
        );
        for &req in batch {
            match req {
                CleanupRequest::Flow(id) => {
                    if let Some(cell) = self
                        .cells
                        .get(&id.key)
                        .filter(|entry| entry.value().identity == id)
                        .map(|entry| Arc::clone(entry.value()))
                    {
                        let mut state = cell.state.lock();
                        match &mut *state {
                            CellState::Pending { armed: true, .. } => {
                                drop(state);
                                armed.push((req, cell));
                                continue;
                            }
                            CellState::Pending { verdicts, .. } => {
                                let verdicts = std::mem::take(verdicts);
                                *state = CellState::dead();
                                drop(state);
                                cell.changed.notify_waiters();
                                requests.push(req.retire_request());
                                items.push(Some((id, verdicts)));
                            }
                            _ => drop(state),
                        }
                    }
                    settled.push(req);
                }
                CleanupRequest::Token { .. } => {
                    requests.push(req.retire_request());
                    items.push(None);
                    settled.push(req);
                }
            }
        }
        let outcomes = (!requests.is_empty())
            .then(|| self.retire_pending_batch(backend.as_mut(), &requests).ok())
            .flatten();
        drop(backend);
        let mut outcomes = outcomes.map(Vec::into_iter);
        for item in items {
            let outcome = outcomes.as_mut().and_then(Iterator::next);
            let is_flow = item.is_some();
            if let Some((id, verdicts)) = item {
                self.retire_staged_flow(id, verdicts);
            }
            if let Some(outcome) = outcome {
                let _ = self.classify_retire_outcome(outcome, is_flow);
            }
        }
        Some((settled, armed))
    }

    pub(in crate::control) async fn run_watchdog(self: Arc<Self>, mut stop: watch::Receiver<bool>) {
        let mut interval = tokio::time::interval(WATCHDOG_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = interval.tick() => self.watchdog_tick().await,
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        return;
                    }
                }
            }
        }
    }

    pub(super) async fn watchdog_tick(&self) {
        self.drain_scheduled_cleanups().await;
        let now = Instant::now();
        let (mut overdue, mut expired) = (Vec::new(), Vec::new());
        for entry in &self.cells {
            let state = entry.value().state.lock();
            if let CellState::Pending {
                started_at,
                armed: false,
                ..
            } = &*state
                && now.saturating_duration_since(*started_at) >= HARD_HOLD_TIMEOUT
            {
                overdue.push(Arc::clone(entry.value()));
            } else if state.terminal_expiry().is_some_and(|expiry| expiry <= now) {
                expired.push((*entry.key(), Arc::clone(entry.value())));
            }
        }
        for cell in overdue {
            let _ = self.expire_unarmed_pending(&cell);
        }
        for (key, cell) in expired {
            self.remove_if_expired(key, &cell, now);
        }
        self.drain_scheduled_cleanups().await;
        self.notify_empty_if_needed();
    }

    pub(super) async fn drain_scheduled_cleanups(&self) {
        self.drain_scheduled_cleanups_inner(false).await;
    }

    async fn drain_scheduled_cleanups_inner(&self, blocking: bool) {
        let _drainer = self.cleanup_drainer.lock().await;
        let mut deferred = HashSet::new();
        loop {
            let batch: Vec<_> = self
                .scheduled_cleanups
                .lock()
                .iter()
                .copied()
                .filter(|request| !deferred.contains(request))
                .take(crate::ebpf::RETIRE_BATCH_CAPACITY)
                .collect();
            if batch.is_empty() {
                self.notify_empty_if_needed();
                return;
            }
            let Some((settled, armed)) = self.retire_cleanup_batch(&batch, blocking).await else {
                return;
            };
            if !settled.is_empty() {
                let mut scheduled = self.scheduled_cleanups.lock();
                for request in settled {
                    scheduled.remove(&request);
                }
            }
            self.notify_empty_if_needed();
            if armed.is_empty() {
                continue;
            }
            if blocking {
                for (_, cell) in armed {
                    self.wait_armed(&cell).await;
                }
            } else {
                deferred.extend(armed.into_iter().map(|(request, _)| request));
            }
        }
    }

    pub(super) fn expire_unarmed_pending(&self, cell: &FlowCell) -> PendingUdpDecisionError {
        let _cleanup = self.enter_cleanup();
        let identity = cell.identity;
        let verdicts = {
            let mut state = cell.state.lock();
            let CellState::Pending {
                armed, verdicts, ..
            } = &mut *state
            else {
                return PendingUdpDecisionError::StaleIdentity;
            };
            if *armed {
                return PendingUdpDecisionError::ArmedInProgress;
            }
            let verdicts = std::mem::take(verdicts);
            *state = CellState::dead();
            self.schedule_cleanup(CleanupRequest::Token {
                key: identity.key,
                decision_token: identity.owner.token,
            });
            verdicts
        };
        cell.changed.notify_waiters();
        self.retire_staged_flow(identity, verdicts);
        PendingUdpDecisionError::StaleIdentity
    }

    pub(super) fn matching_cell(
        &self,
        identity: PendingUdpIdentity,
    ) -> Result<Arc<FlowCell>, PendingUdpDecisionError> {
        let cell = self
            .cells
            .get(&identity.key)
            .map(|entry| Arc::clone(entry.value()))
            .ok_or(PendingUdpDecisionError::StaleIdentity)?;
        if cell.identity != identity {
            self.stats.record_udp_nfqueue_token_mismatch();
            return Err(PendingUdpDecisionError::StaleIdentity);
        }
        Ok(cell)
    }

    pub(super) fn insert_dead_vacant(
        &self,
        vacant: dashmap::mapref::entry::VacantEntry<'_, FlowKey, Arc<FlowCell>>,
        key: FlowKey,
        owner: crate::ebpf::UdpFlowOwner,
        flow_slot: OwnedSemaphorePermit,
    ) {
        let identity = PendingUdpIdentity::new(honk_datapath::ScopeId::HOST, key, owner, 0);
        vacant.insert(Arc::new(FlowCell::terminal(
            identity,
            CellState::Dead {
                expires_at: Instant::now() + TERMINAL_GRACE,
            },
            flow_slot,
        )));
        self.stats.increment_udp_nfqueue_active_flows();
    }

    pub(super) fn remove_if_expired(
        &self,
        key: FlowKey,
        cell: &Arc<FlowCell>,
        now: Instant,
    ) -> bool {
        let dashmap::mapref::entry::Entry::Occupied(occupied) = self.cells.entry(key) else {
            return false;
        };
        if !Arc::ptr_eq(occupied.get(), cell) {
            return false;
        }
        let state = cell.state.lock();
        if !state.terminal_expiry().is_some_and(|expiry| expiry <= now) {
            return false;
        }
        drop(state);
        occupied.remove();
        self.stats.decrement_udp_nfqueue_active_flows();
        self.notify_empty_if_needed();
        true
    }

    pub(super) fn remove_cell_now(&self, key: FlowKey, cell: &Arc<FlowCell>) -> bool {
        let dashmap::mapref::entry::Entry::Occupied(occupied) = self.cells.entry(key) else {
            return false;
        };
        if !Arc::ptr_eq(occupied.get(), cell) {
            return false;
        }
        occupied.remove();
        self.stats.decrement_udp_nfqueue_active_flows();
        self.notify_empty_if_needed();
        true
    }

    pub(super) fn schedule_cleanup_for_key(&self, key: FlowKey, decision_token: u32) {
        let Some(entry) = self.cells.try_entry(key) else {
            self.schedule_cleanup(CleanupRequest::Token {
                key,
                decision_token,
            });
            return;
        };
        match entry {
            dashmap::mapref::entry::Entry::Occupied(occupied)
                if occupied.get().identity.owner.token == decision_token =>
            {
                let cell = Arc::clone(occupied.get());
                drop(occupied);
                let Some(mut state) = cell.state.try_lock() else {
                    self.schedule_cleanup(CleanupRequest::Token {
                        key,
                        decision_token,
                    });
                    return;
                };
                let should_schedule = match &mut *state {
                    CellState::Pending { armed: true, .. } => false,
                    CellState::Pending { cancelling, .. } => {
                        *cancelling = true;
                        true
                    }
                    _ => true,
                };
                drop(state);
                if should_schedule {
                    self.schedule_cleanup(CleanupRequest::Flow(cell.identity));
                }
            }
            dashmap::mapref::entry::Entry::Occupied(occupied) => {
                drop(occupied);
                self.schedule_cleanup(CleanupRequest::Token {
                    key,
                    decision_token,
                });
            }
            dashmap::mapref::entry::Entry::Vacant(vacant) => {
                drop(vacant);
                self.schedule_cleanup(CleanupRequest::Token {
                    key,
                    decision_token,
                });
            }
        }
    }

    pub(super) fn schedule_cleanup(&self, request: CleanupRequest) {
        let mut requests = self.scheduled_cleanups.lock();
        if requests.contains(&request) {
            return;
        }
        if requests.len() >= MAX_SCHEDULED_CLEANUPS {
            drop(requests);
            self.signal_fatal(PendingUdpFatal::new(
                "cleanup scheduling",
                "scheduled cleanup set reached NFQUEUE maxlen",
            ));
            return;
        }
        requests.insert(request);
    }

    pub(super) fn accept_one(&self, verdict: HeldVerdict, mark: u32) {
        let _ = self.accept_one_fatal(verdict, mark);
    }

    pub(super) fn accept_one_fatal(
        &self,
        mut verdict: HeldVerdict,
        mark: u32,
    ) -> Result<(), PendingUdpDecisionError> {
        match verdict.guard.accept(mark) {
            Ok(()) => {
                self.stats
                    .record_udp_nfqueue_direct_accepted(verdict.received_at.elapsed());
                Ok(())
            }
            Err(error) => {
                self.stats.record_udp_nfqueue_verdict_error();
                let fatal = PendingUdpFatal::new("NF_ACCEPT verdict", error);
                self.signal_fatal(fatal.clone());
                Err(fatal.into())
            }
        }
    }

    pub(super) fn drop_one(&self, verdict: HeldVerdict, outcome: DropOutcome) {
        let _ = self.drop_one_fatal(verdict, outcome);
    }

    pub(super) fn drop_one_fatal(
        &self,
        mut verdict: HeldVerdict,
        outcome: DropOutcome,
    ) -> Result<(), PendingUdpDecisionError> {
        match verdict.guard.drop_packet() {
            Ok(()) => {
                let elapsed = verdict.received_at.elapsed();
                match outcome {
                    DropOutcome::Proxy => {
                        self.stats.record_udp_nfqueue_proxy_copied();
                        self.stats.record_udp_nfqueue_proxy_dropped(elapsed);
                    }
                    DropOutcome::Block => self.stats.record_udp_nfqueue_block(elapsed),
                    DropOutcome::Cancel => self.stats.record_udp_nfqueue_cancel(elapsed),
                    DropOutcome::Other => self.stats.record_udp_nfqueue_drop(elapsed),
                }
                Ok(())
            }
            Err(error) => {
                self.stats.record_udp_nfqueue_verdict_error();
                let fatal = PendingUdpFatal::new("NF_DROP verdict", error);
                self.signal_fatal(fatal.clone());
                Err(fatal.into())
            }
        }
    }

    pub(super) fn drop_many(&self, mut verdicts: VecDeque<HeldVerdict>, outcome: DropOutcome) {
        while let Some(verdict) = verdicts.pop_front() {
            if self.drop_one_fatal(verdict, outcome).is_err() {
                return;
            }
        }
    }

    pub(super) fn record_commit_mismatch(&self, result: UdpDecisionCommitResult) {
        if matches!(result, UdpDecisionCommitResult::TokenMismatch) {
            self.stats.record_udp_nfqueue_token_mismatch();
        }
    }

    pub(super) fn fatal_error(
        &self,
        operation: &'static str,
        detail: String,
    ) -> PendingUdpDecisionError {
        let fatal = PendingUdpFatal::new(operation, detail);
        self.signal_fatal(fatal.clone());
        fatal.into()
    }

    pub(super) fn signal_fatal(&self, fatal: PendingUdpFatal) {
        let _ = self.fatal.try_send(fatal);
    }

    pub(super) fn notify_empty_if_needed(&self) {
        if self.is_empty() {
            self.empty.notify_waiters();
        }
    }

    pub(in crate::control) fn is_empty(&self) -> bool {
        self.cells.is_empty()
            && self.scheduled_cleanups.lock().is_empty()
            && self.commits.is_idle()
            && self.active_cleanups.load(Ordering::Acquire) == 0
    }

    pub(in crate::control) async fn wait_empty(&self) {
        cell::wait_notify(&self.empty, || self.is_empty()).await;
    }

    pub(in crate::control) async fn cancel_all(&self) {
        self.admission.close_and_wait().await;
        loop {
            let (mut pending, mut armed) = (Vec::new(), Vec::new());
            for entry in &self.cells {
                let cell = entry.value();
                match &*cell.state.lock() {
                    CellState::Pending { armed: true, .. } => armed.push(Arc::clone(cell)),
                    CellState::Pending { armed: false, .. } => {
                        pending.push(CleanupRequest::Flow(cell.identity));
                    }
                    _ => {}
                }
            }
            let mut recheck = !armed.is_empty();
            for cell in armed {
                self.wait_armed(&cell).await;
            }
            for chunk in pending.chunks(crate::ebpf::RETIRE_BATCH_CAPACITY) {
                if let Some((_, late_armed)) = self.retire_cleanup_batch(chunk, true).await {
                    recheck |= !late_armed.is_empty();
                    for (_, cell) in late_armed {
                        self.wait_armed(&cell).await;
                    }
                }
            }
            if !recheck {
                break;
            }
        }
        self.drain_scheduled_cleanups_inner(true).await;
        let leftovers: Vec<_> = self
            .cells
            .iter()
            .map(|entry| (*entry.key(), Arc::clone(entry.value())))
            .collect();
        for (key, cell) in leftovers {
            self.remove_cell_now(key, &cell);
        }
        self.notify_empty_if_needed();
    }
}
