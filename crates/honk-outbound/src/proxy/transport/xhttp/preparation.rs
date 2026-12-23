use std::{sync::Arc, time::Duration};

use parking_lot::Mutex;
use tokio::{net::TcpStream, sync::Notify};

use super::runtime::{Peer, Phase};
use super::session::RequestOwner;
use super::stream::Flow;
use super::upload::UploadLane;
use super::{XhttpRuntime, XhttpSession};
use crate::runtime::NodeRuntime;
use crate::runtime::flow_observation::{self, FlowObserver};
use crate::session::{
    DetachedSessionReservation, ManagedSession, SessionState, SpeculativeCheckout,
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
    // Only this candidate's requests and lanes clone these usage tokens.
    shared: Vec<(Arc<XhttpSession>, Arc<()>)>,
    upload: Option<Arc<XhttpSession>>,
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
    ) -> anyhow::Result<(Arc<XhttpSession>, RequestOwner)> {
        // Keep a joined dial receiver across private capacity rechecks.
        let checkout = async {
            tokio::select! {
                biased;
                error = self.cancellation_error() => Err(error),
                result = flow_observation::without(self.peer.pool.checkout_speculative()) => result,
            }
        };
        tokio::pin!(checkout);
        let mut joined = false;
        let checkout = loop {
            let changed = self.changed.notified();
            let capacity = self.peer.pool.capacity_changed();
            tokio::pin!(changed, capacity);
            changed.as_mut().enable();
            capacity.as_mut().enable();
            let mut available = None;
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
                            let request = (session.clone(), RequestOwner::Pool { _permit: permit });
                            if !joined {
                                return Ok(request);
                            }
                            available = Some(request);
                            break;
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
                result = &mut checkout => break result?,
                Some(request) = std::future::ready(available) => return Ok(request),
                _ = &mut changed => {},
                _ = &mut capacity, if watch_private => {},
            }
            joined = true;
            // A joined dial may have finished between the select's two polls.
            if let std::task::Poll::Ready(result) = futures_util::poll!(&mut checkout) {
                break result?;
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
            } else {
                let usage = match state.shared.iter().find(|(s, _)| Arc::ptr_eq(s, &session)) {
                    Some((_, token)) => token.clone(),
                    None => {
                        let token = Arc::new(());
                        state.shared.push((session.clone(), token.clone()));
                        token
                    }
                };
                let owner = RequestOwner::Shared {
                    _permit: permit,
                    _usage: usage,
                };
                return Ok((session, owner));
            }
        } else if let Some(slot) = private {
            DetachedSessionReservation::commit_all(vec![slot])?;
        }
        Ok((session, RequestOwner::Pool { _permit: permit }))
    }

    pub(super) fn select_upload(&self, carrier: &Arc<XhttpSession>) {
        self.state.lock().upload = Some(carrier.clone());
    }

    pub(super) fn replace_lane(&self, lane: &mut Arc<UploadLane>, next: Arc<UploadLane>) {
        self.replaced(&lane.session);
        let mut state = self.state.lock();
        if state.phase == PhaseState::Open {
            state.upload = Some(next.session.clone());
        }
        *lane = next;
    }

    pub(super) fn replaced(&self, old: &Arc<XhttpSession>) {
        for (session, reservation) in &mut self.state.lock().sessions {
            if Arc::ptr_eq(session, old) {
                reservation.supersede();
            }
        }
    }
}

/// Winner-only publication guard. Dropping a loser closes only its private sessions.
pub(crate) struct XhttpPreparation {
    transport: Arc<XhttpRuntime>,
    states: Vec<Arc<PreparationState>>,
    observer: Option<FlowObserver>,
    pub(super) flow: Option<Arc<Flow>>,
}

impl XhttpPreparation {
    /// Each state publishes into its own peer's pool.
    pub(super) fn new(transport: Arc<XhttpRuntime>, states: Vec<Arc<PreparationState>>) -> Self {
        Self {
            transport,
            states,
            observer: flow_observation::current(),
            flow: None,
        }
    }
    pub(crate) fn commit(mut self) -> anyhow::Result<()> {
        // The lifecycle lock fences publication against retirement and shutdown.
        let lifecycle = self.transport.lifecycle.lock();
        anyhow::ensure!(!lifecycle.is_retired(), "XHTTP runtime retired");
        let mut states: Vec<_> = self.states.iter().map(|state| state.state.lock()).collect();
        let mut reused_upload = None;
        let mut failed_carrier = None;
        for state in &states {
            state.phase.ensure_open()?;
            for (session, usage) in &state.shared {
                let selected = state
                    .upload
                    .as_ref()
                    .is_some_and(|s| Arc::ptr_eq(s, session));
                if selected {
                    reused_upload = Some(session.peer);
                }
                if session.is_failed_terminal() && (selected || Arc::strong_count(usage) > 1) {
                    failed_carrier.get_or_insert(session);
                }
            }
        }
        // A failed POST may already have released its last shared usage token.
        let failure = self.flow.as_deref().and_then(Flow::error);
        if let Some(error) = failure.or_else(|| failed_carrier.map(|s| s.stopped())) {
            return Err(error.into());
        }
        // One validation covers every peer: a dead carrier on either side publishes neither.
        DetachedSessionReservation::commit_all(
            states
                .iter_mut()
                .flat_map(|state| std::mem::take(&mut state.sessions))
                .map(|(_, reservation)| reservation)
                .collect(),
        )?;
        for (mut state, peer) in states.into_iter().zip(&self.states) {
            state.phase = PhaseState::Committed;
            state.shared.clear();
            state.upload = None;
            peer.changed.notify_waiters();
        }
        drop(lifecycle);
        if let Some((observer, peer)) = self.observer.take().zip(reused_upload) {
            observer.attached(peer);
        }
        Ok(())
    }
}

impl Drop for XhttpPreparation {
    fn drop(&mut self) {
        for peer in &self.states {
            let mut state = peer.state.lock();
            if state.phase == PhaseState::Open {
                let pending = std::mem::take(&mut *state);
                state.phase = PhaseState::Cancelled;
                drop(state);
                peer.changed.notify_waiters();
                drop(pending);
            }
        }
    }
}
