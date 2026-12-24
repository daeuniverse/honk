use std::sync::Arc;
use std::time::Duration;

use anyhow::anyhow;
use tokio::time::Instant;

use super::{
    DetachedSessionReservation, DialSignal, KeyPool, ManagedSession, PoolState, SessionPermit,
    SessionPool, SessionState, SpeculativeCheckout,
};

impl<S: ManagedSession + 'static> std::fmt::Debug for SpeculativeCheckout<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Shared { .. } => f.debug_tuple("SpeculativeCheckout::Shared").finish(),
            Self::Detached(_) => f.debug_tuple("SpeculativeCheckout::Detached").finish(),
        }
    }
}

impl<S: ManagedSession + 'static> std::fmt::Debug for DetachedSessionReservation<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DetachedSessionReservation")
            .field("slot_id", &self.slot_id)
            .finish_non_exhaustive()
    }
}

impl<S: ManagedSession + 'static> SessionPool<S> {
    /// Atomically reserve an existing stream slot, or reserve capacity for
    /// one caller-owned speculative physical dial. Unlike [`Self::offer`], a
    /// detached dial is never spawned by the pool: aborting its caller drops
    /// the reservation and therefore the dial/session with it.
    pub async fn checkout_speculative(self: &Arc<Self>) -> anyhow::Result<SpeculativeCheckout<S>> {
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        loop {
            let capacity_changed = self.capacity_notify.notified();
            tokio::pin!(capacity_changed);
            capacity_changed.as_mut().enable();
            enum Step<S: ManagedSession + 'static> {
                Shared(Arc<S>, SessionPermit<S>),
                Wait(tokio::sync::watch::Receiver<DialSignal>),
                Capacity,
                Detached(u64),
            }
            let step = self.admit(|pool, parent_full| {
                for session in &pool.sessions {
                    if session.state() == SessionState::Active
                        && let Some(permit) = self.try_reserve(session)
                    {
                        return Ok(Step::Shared(session.clone(), permit));
                    }
                }
                let step = if let Some((_, done)) = &pool.dial_done {
                    // A normal offer already owns capacity for this dial;
                    // wait rather than oversubscribe the hard cap.
                    Step::Wait(done.subscribe())
                } else if let Some(wait) = pool
                    .next_dial_at
                    .and_then(|at| at.checked_duration_since(Instant::now()))
                    .filter(|wait| *wait > Duration::ZERO)
                {
                    // Like offer(), fail fast instead of parking during backoff.
                    return Err(anyhow!("session dial backing off ({wait:?} remaining)"));
                } else if parent_full {
                    return Err(crate::proxy::PacketRejection::Capacity.into());
                } else if pool.reserved_slots() >= self.config.max_sessions {
                    Step::Capacity
                } else {
                    pool.initial_reservation = false;
                    let slot_id = pool.next_provisional_id;
                    pool.next_provisional_id += 1;
                    pool.provisional.insert(slot_id, None);
                    Step::Detached(slot_id)
                };
                Ok(step)
            })?;

            match step {
                Step::Shared(session, permit) => {
                    if let Some(observer) = crate::runtime::flow_observation::current() {
                        observer.attached(None);
                    }
                    return Ok(SpeculativeCheckout::Shared { session, permit });
                }
                Step::Detached(slot_id) => {
                    return Ok(SpeculativeCheckout::Detached(DetachedSessionReservation {
                        pool: Arc::clone(self),
                        slot_id,
                        active: true,
                        superseded: false,
                    }));
                }
                Step::Capacity => {
                    tokio::select! {
                        _ = &mut capacity_changed => {}
                        _ = shutdown_rx.changed() => return Err(Self::pool_closed_err()),
                    }
                }
                Step::Wait(rx) => match DialSignal::wait(rx, &mut shutdown_rx).await {
                    DialSignal::Closed => return Err(Self::pool_closed_err()),
                    DialSignal::Failed(error) => {
                        return Err(anyhow::Error::new(error).context("session dial failed"));
                    }
                    DialSignal::Pending | DialSignal::Done => {}
                },
            }
        }
    }
}

impl<S: ManagedSession + 'static> DetachedSessionReservation<S> {
    pub(crate) fn set_superseded(&mut self, superseded: bool) {
        self.superseded = superseded;
    }

    // Replaced lanes and extra POSTs can finish before commit. A shared GET
    // or an outstanding response still needs the carrier.
    pub(crate) fn required(&self, session: &S) -> bool {
        !self.superseded || session.active_streams() != 0
    }

    /// Wait until the captured pool generation begins retirement or shutdown.
    /// Callers race this against their detached physical dial so generation
    /// retirement cancels work that the pool deliberately does not own.
    pub async fn cancelled(&self) {
        let mut shutdown_rx = self.pool.shutdown_tx.subscribe();
        if self.pool.state() != PoolState::Running {
            return;
        }
        let _ = shutdown_rx.changed().await;
    }

    /// Attach a completed detached session and reserve its first pool-owned stream
    /// permit. Retirement, shutdown, and cancellation close it until commit.
    pub fn attach(&mut self, session: &Arc<S>) -> anyhow::Result<SessionPermit<S>> {
        {
            let mut pool = self.pool.pool.lock();
            if self.active
                && self.pool.state() == PoolState::Running
                && let Some(slot @ None) = pool.provisional.get_mut(&self.slot_id)
            {
                session.bind_capacity_notify(self.pool.capacity_notify.clone());
                *slot = Some(session.clone());
            } else {
                drop(pool);
                session.close();
                return Err(SessionPool::<S>::pool_closed_err());
            }
        }
        self.pool
            .try_reserve(session)
            .ok_or_else(|| match session.state() {
                SessionState::Active => anyhow::Error::new(crate::proxy::PacketRejection::Capacity)
                    .context("detached session has no stream capacity"),
                _ => session.stopped().into(),
            })
    }

    /// Stage against the reusable cap without releasing the rollback slot.
    fn stage(&self, pool: &KeyPool<S>, active: &mut usize) -> anyhow::Result<Arc<S>> {
        let session = pool
            .provisional
            .get(&self.slot_id)
            .and_then(Option::as_ref)
            .filter(|_| self.active && self.pool.state() == PoolState::Running)
            .ok_or_else(SessionPool::<S>::pool_closed_err)?;
        // Normal offers can fill the pool while these sessions are private.
        if session.state() == SessionState::Active {
            if *active >= self.pool.config.max_sessions {
                session.begin_drain();
            } else {
                *active += 1;
            }
        }
        Ok(session.clone())
    }

    pub fn commit(mut self) -> anyhow::Result<Arc<S>> {
        let mut pool = self.pool.pool.lock();
        let session = self.stage(&pool, &mut pool.active_slots())?;
        if session.is_closed() {
            return Err(session.stopped().into());
        }
        pool.provisional.remove(&self.slot_id);
        self.active = false;
        pool.sessions.retain(|s| !s.is_closed());
        pool.sessions.push(session.clone());
        drop(pool);
        self.pool.capacity_notify.notify_waiters();
        self.pool.work_notify.notify_one();
        Ok(session)
    }

    /// Lock peers in address order, never a mix of parents and children.
    /// Check the candidate under those locks, before disarming any rollback slot.
    pub(crate) fn commit_all(
        mut reservations: Vec<Self>,
        candidate_error: impl FnOnce() -> Option<std::io::Error>,
    ) -> anyhow::Result<()> {
        reservations.sort_by_key(|r| Arc::as_ptr(&r.pool));
        anyhow::ensure!(
            reservations.iter().all(|r| r.pool.parent.is_some())
                || reservations.iter().all(|r| r.pool.parent.is_none()),
            "mixed private and shared session publication"
        );
        let groups = || reservations.chunk_by(|a, b| Arc::ptr_eq(&a.pool, &b.pool));
        let owners: Vec<_> = groups().map(|group| group[0].pool.clone()).collect();
        let mut pools: Vec<_> = owners.iter().map(|owner| owner.pool.lock()).collect();
        let mut staged = Vec::with_capacity(reservations.len());
        for (group, pool) in groups().zip(&pools) {
            let mut active = pool.active_slots();
            for r in group {
                staged.push((Some(r.stage(pool, &mut active)?), false));
            }
        }
        // Draining can close a carrier. Freeze every exemption before checking liveness:
        // a later permit release must not excuse a death on an earlier carrier.
        for (r, (member, required)) in reservations.iter().zip(&mut staged) {
            *required = member.as_deref().is_some_and(|s| r.required(s));
        }
        if let Some(error) = candidate_error() {
            return Err(error.into());
        }
        for (member, required) in &mut staged {
            let closed = member.take_if(|s| s.is_closed());
            if let (true, Some(session)) = (*required, closed) {
                return Err(session.stopped().into());
            }
        }
        let mut staged = staged.into_iter().map(|(member, _)| member);
        for (group, pool) in groups().zip(&mut pools) {
            pool.sessions.retain(|s| !s.is_closed());
            for r in group {
                pool.provisional.remove(&r.slot_id);
            }
            pool.sessions
                .extend(staged.by_ref().take(group.len()).flatten());
        }
        for r in &mut reservations {
            r.active = false;
        }
        drop(pools);
        for owner in owners {
            owner.capacity_notify.notify_waiters();
            owner.work_notify.notify_one();
        }
        Ok(())
    }
}

impl<S: ManagedSession + 'static> Drop for DetachedSessionReservation<S> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let session = self
            .pool
            .pool
            .lock()
            .provisional
            .remove(&self.slot_id)
            .flatten();
        self.active = false;
        if let Some(session) = session {
            session.close();
        }
        self.pool.capacity_notify.notify_waiters();
    }
}
