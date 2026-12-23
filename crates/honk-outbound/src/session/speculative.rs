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
                Backoff(Duration),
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
                    Step::Backoff(wait)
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
                Step::Backoff(wait) => {
                    // Same fast-fail contract as offer(): speculative callers
                    // are exploratory by definition and must not park.
                    return Err(anyhow!("session dial backing off ({wait:?} remaining)"));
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
    pub(crate) fn supersede(&mut self) {
        self.superseded = true;
    }

    // Replaced uploads may finish before commit. A GET sharing the carrier
    // still needs it, even if the upload has moved to a new lane.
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

    /// Promote the attached session exactly once into the captured pool. A
    /// terminal pool removes the slot and closes the session instead of
    /// allowing a stale generation to repopulate it.
    pub fn commit(mut self) -> anyhow::Result<Arc<S>> {
        let session = {
            let mut pool = self.pool.pool.lock();
            // Leave terminal rollback to Drop, after unlocking the pool.
            if self.pool.state() != PoolState::Running {
                return Err(SessionPool::<S>::pool_closed_err());
            }
            let session = pool
                .provisional
                .remove(&self.slot_id)
                .flatten()
                .ok_or_else(SessionPool::<S>::pool_closed_err)?;
            if !self.publish(&mut pool, session.clone()) {
                return Err(session.stopped().into());
            }
            session
        };
        self.active = false;
        self.pool.capacity_notify.notify_waiters();
        self.pool.work_notify.notify_one();
        Ok(session)
    }

    /// Publish one winner's physical sessions, which may span pools, while holding
    /// every owning pool lock. Every reservation is validated before any session
    /// becomes reusable.
    pub(crate) fn commit_all(mut reservations: Vec<Self>) -> anyhow::Result<()> {
        // A fixed lock order keeps concurrent multi-pool commits deadlock-free.
        let mut owners: Vec<_> = reservations.iter().map(|r| r.pool.clone()).collect();
        owners.sort_unstable_by_key(Arc::as_ptr);
        owners.dedup_by(|a, b| Arc::ptr_eq(a, b));
        // Never lock a child here while snapshotting its parent's private slots.
        anyhow::ensure!(
            owners.iter().all(|p| p.parent.is_some()) || owners.iter().all(|p| p.parent.is_none()),
            "mixed private and shared session publication"
        );
        let owner_of = |reservation: &Self| {
            owners
                .iter()
                .position(|owner| Arc::ptr_eq(owner, &reservation.pool))
                .expect("reservation owner")
        };
        {
            let mut pools: Vec<_> = owners.iter().map(|owner| owner.pool.lock()).collect();
            if owners
                .iter()
                .any(|owner| owner.state() != PoolState::Running)
            {
                return Err(SessionPool::<S>::pool_closed_err());
            }
            // Validate the entire winner before exposing any member to other flows.
            for reservation in &reservations {
                let session = pools[owner_of(reservation)]
                    .provisional
                    .get(&reservation.slot_id)
                    .and_then(Option::as_ref);
                if !reservation.active
                    || !session.is_some_and(|s| !s.is_closed() || !reservation.required(s))
                {
                    return Err(SessionPool::<S>::pool_closed_err());
                }
            }
            for reservation in &mut reservations {
                let index = owner_of(reservation);
                let session = pools[index]
                    .provisional
                    .remove(&reservation.slot_id)
                    .flatten()
                    .expect("validated detached session");
                reservation.publish(&mut pools[index], session);
                reservation.active = false;
            }
        }
        for owner in &owners {
            owner.capacity_notify.notify_waiters();
            owner.work_notify.notify_one();
        }
        Ok(())
    }

    fn publish(&self, pool: &mut KeyPool<S>, session: Arc<S>) -> bool {
        pool.sessions.retain(|existing| !existing.is_closed());
        // Normal offers may fill the pool while these already-admitted streams are private.
        if session.state() == SessionState::Active
            && pool.active_slots() >= self.pool.config.max_sessions
        {
            session.begin_drain();
        }
        if session.is_closed() {
            return false;
        }
        pool.sessions.push(session);
        true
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
