use std::{sync::Arc, time::Duration};

use parking_lot::Mutex;
use tokio::{net::TcpStream, sync::Notify};

use super::runtime::{Peer, Phase};
use super::{XhttpRuntime, XhttpSession};
use crate::runtime::NodeRuntime;
use crate::runtime::flow_observation::{self, FlowObserver};
use crate::session::{
    DetachedSessionReservation, ManagedSession, SessionPermit, SessionState, SpeculativeCheckout,
};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum PhaseState {
    #[default]
    Open,
    Committed,
    Cancelled,
}

impl PhaseState {
    fn ensure_open(self) -> anyhow::Result<()> {
        anyhow::ensure!(self != Self::Cancelled, "XHTTP preparation cancelled");
        Ok(())
    }
}

#[derive(Default)]
struct State {
    phase: PhaseState,
    download_bound: bool,
    sessions: Vec<(Arc<XhttpSession>, DetachedSessionReservation<XhttpSession>)>,
    // Borrowed carriers participate in validation, never in rollback or publication.
    shared: Vec<(Arc<XhttpSession>, bool)>,
}

impl State {
    fn reused(&self, carrier: &Arc<XhttpSession>) -> bool {
        self.shared.iter().any(|(s, _)| Arc::ptr_eq(s, carrier))
    }
}

/// One candidate's unpublished physical sessions for one peer. Shared sessions remain pool-owned.
pub(super) struct PreparationState {
    transport: Arc<XhttpRuntime>,
    pub(super) peer: Peer,
    state: Mutex<State>,
    changed: Notify,
}

impl PreparationState {
    pub(super) fn new(transport: Arc<XhttpRuntime>, peer: Peer) -> Arc<Self> {
        Arc::new(Self {
            transport,
            peer,
            state: Mutex::default(),
            changed: Notify::new(),
        })
    }

    pub(super) fn bind_download(&self) {
        self.state.lock().download_bound = true;
    }

    pub(super) async fn cancellation_error(&self) -> anyhow::Error {
        loop {
            let changed = self.changed.notified();
            let lifecycle_changed = self.transport.lifecycle_changed.notified();
            tokio::pin!(changed, lifecycle_changed);
            changed.as_mut().enable();
            lifecycle_changed.as_mut().enable();
            {
                let lifecycle = self.transport.lifecycle.lock();
                let state = self.state.lock();
                if state.phase == PhaseState::Cancelled
                    || (lifecycle.is_retired() && state.phase != PhaseState::Committed)
                    || lifecycle.phase == Phase::ShuttingDown
                {
                    break;
                }
            }
            tokio::select! { _ = changed => {}, _ = lifecycle_changed => {} }
        }
        anyhow::anyhow!("XHTTP preparation cancelled")
    }

    pub(super) async fn reserve(
        self: &Arc<Self>,
        runtime: &Arc<NodeRuntime>,
        tcp: Arc<Mutex<Option<TcpStream>>>,
        timeout: Duration,
    ) -> anyhow::Result<(Arc<XhttpSession>, SessionPermit<XhttpSession>)> {
        // Keep a joined dial receiver across private capacity rechecks.
        let checkout = flow_observation::without(self.peer.pool.checkout_speculative());
        tokio::pin!(checkout);
        let checkout = loop {
            let changed = self.changed.notified();
            let capacity = self.peer.pool.capacity_changed();
            tokio::pin!(changed, capacity);
            changed.as_mut().enable();
            capacity.as_mut().enable();
            let mut watch_private = false;
            let phase = {
                let lifecycle = self.transport.lifecycle.lock();
                let mut state = self.state.lock();
                state.phase.ensure_open()?;
                if state.phase == PhaseState::Open {
                    anyhow::ensure!(!lifecycle.is_retired(), "XHTTP runtime retired");
                    // Once a GET is bound, a subsequent POST must not hide its death.
                    let bound = state.download_bound;
                    state.sessions.retain(|(session, slot)| {
                        !session.is_closed() || (bound && slot.required(session))
                    });
                    // Draining predecessors can outlive a lane; check the whole set.
                    for (session, _) in &state.sessions {
                        if let Some(permit) = self.peer.pool.try_reserve(session) {
                            return Ok((session.clone(), permit));
                        }
                        watch_private |= session.state() == SessionState::Active;
                    }
                }
                state.phase
            };
            if phase == PhaseState::Committed {
                return self.peer.reserve(runtime, tcp, timeout).await;
            }
            tokio::select! {
                biased;
                error = self.cancellation_error() => return Err(error),
                result = &mut checkout => break result?,
                _ = &mut changed => {},
                _ = &mut capacity, if watch_private => {},
            }
        };
        let (session, permit, private) = match checkout {
            SpeculativeCheckout::Shared { session, permit } => (session, permit, None),
            SpeculativeCheckout::Detached(mut reservation) => {
                let session = tokio::select! {
                    biased;
                    error = self.cancellation_error() => return Err(error),
                    _ = reservation.cancelled() => anyhow::bail!("XHTTP pool retired during preparation"),
                    result = XhttpRuntime::dial(runtime.clone(), self.peer.node.clone(), tcp, timeout) => result?,
                };
                let permit = reservation.attach(&session)?;
                (session, permit, Some(reservation))
            }
        };
        let lifecycle = self.transport.lifecycle.lock();
        let mut state = self.state.lock();
        state.phase.ensure_open()?;
        if state.phase == PhaseState::Open {
            anyhow::ensure!(!lifecycle.is_retired(), "XHTTP runtime retired");
            if let Some(slot) = private {
                state.sessions.push((session.clone(), slot));
                self.changed.notify_waiters();
            } else if !state.reused(&session) {
                state.shared.push((session.clone(), false));
            }
        } else if let Some(slot) = private {
            DetachedSessionReservation::commit_all(vec![slot])?;
        }
        Ok((session, permit))
    }

    pub(super) fn replaced(&self, old: &Arc<XhttpSession>) {
        let mut state = self.state.lock();
        for (session, reservation) in &mut state.sessions {
            if Arc::ptr_eq(session, old) {
                reservation.supersede();
            }
        }
        for (session, replaced) in &mut state.shared {
            if Arc::ptr_eq(session, old) {
                *replaced = true;
            }
        }
    }

    fn cancel(&self) {
        let sessions = {
            let mut state = self.state.lock();
            if state.phase != PhaseState::Open {
                return;
            }
            state.phase = PhaseState::Cancelled;
            state.shared.clear();
            std::mem::take(&mut state.sessions)
        };
        self.changed.notify_waiters();
        drop(sessions);
    }
}

/// Winner-only publication guard. Dropping a loser closes only its private sessions.
pub(crate) struct XhttpPreparation {
    transport: Arc<XhttpRuntime>,
    states: Vec<Arc<PreparationState>>,
    reused_upload: Option<(FlowObserver, Option<std::net::SocketAddr>)>,
}

impl XhttpPreparation {
    /// Each state publishes into its own peer's pool.
    pub(super) fn new(transport: Arc<XhttpRuntime>, states: Vec<Arc<PreparationState>>) -> Self {
        Self {
            transport,
            states,
            reused_upload: None,
        }
    }
    pub(super) fn select_upload(
        &mut self,
        preparation: &PreparationState,
        carrier: &Arc<XhttpSession>,
    ) {
        if let Some(observer) = flow_observation::current()
            && preparation.state.lock().reused(carrier)
        {
            self.reused_upload = Some((observer, carrier.peer));
        }
    }

    pub(crate) fn commit(mut self) -> anyhow::Result<()> {
        // The lifecycle lock fences publication against retirement and shutdown.
        let lifecycle = self.transport.lifecycle.lock();
        anyhow::ensure!(!lifecycle.is_retired(), "XHTTP runtime retired");
        let mut states: Vec<_> = self.states.iter().map(|state| state.state.lock()).collect();
        for state in &states {
            state.phase.ensure_open()?;
            for (session, replaced) in &state.shared {
                if session.is_failed_terminal() && (!replaced || session.active_streams() != 0) {
                    return Err(session.stopped().into());
                }
            }
        }
        // One validation covers every peer: a dead carrier on either side publishes neither.
        DetachedSessionReservation::commit_all(
            states
                .iter_mut()
                .flat_map(|state| std::mem::take(&mut state.sessions))
                .map(|(_, reservation)| reservation)
                .collect(),
        )?;
        for state in &mut states {
            state.phase = PhaseState::Committed;
            state.shared.clear();
        }
        drop(states);
        for state in &self.states {
            state.changed.notify_waiters();
        }
        drop(lifecycle);
        if let Some((observer, peer)) = self.reused_upload.take() {
            observer.attached(peer);
        }
        Ok(())
    }
}

impl Drop for XhttpPreparation {
    fn drop(&mut self) {
        for state in &self.states {
            state.cancel();
        }
    }
}
