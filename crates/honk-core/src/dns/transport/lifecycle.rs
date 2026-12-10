use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::owned_task::OwnedTask;
use crate::dns::upstream_pool::admission::AdmissionGate;
use futures::FutureExt;
use futures::future::{BoxFuture, Shared};
use honk_outbound::SharedError;
use parking_lot::Mutex;
use tokio::sync::watch;

type BuildResult<T> = Option<Result<Arc<T>, SharedError>>;
pub(crate) type Teardown = Shared<BoxFuture<'static, ()>>;

struct Waiter<'a, T> {
    inner: &'a Mutex<SlotInner<T>>,
    generation: u64,
}

impl<T> Drop for Waiter<'_, T> {
    fn drop(&mut self) {
        let mut inner = self.inner.lock();
        if inner.generation == self.generation
            && let SlotState::Building { waiters, .. } = &mut inner.state
        {
            *waiters -= 1;
        }
    }
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LifecycleState {
    Building,
    Ready,
    Closing,
    Closed,
}

fn cancelled() -> anyhow::Error {
    anyhow::Error::new(honk_outbound::proxy::PacketRejection::Cancelled)
        .context("DNS transport builder cancelled or pool closed")
}

enum SlotState<T> {
    Building {
        waiters: usize,
        result: watch::Receiver<BuildResult<T>>,
        task: OwnedTask<Option<T>>,
    },
    Stopping(Teardown),
    Ready(Arc<T>),
    Closing {
        value: Arc<T>,
        teardown: Shared<BoxFuture<'static, ()>>,
    },
    Closed,
}

struct SlotInner<T> {
    state: SlotState<T>,
    generation: u64,
    idle_retiring: bool,
}

pub(crate) struct LifecycleSlot<T> {
    inner: Arc<Mutex<SlotInner<T>>>,
    admission: Arc<AdmissionGate>,
    init_count: AtomicUsize,
    close_count: AtomicUsize,
}

struct IdleRetirementGuard<T> {
    slot: Arc<LifecycleSlot<T>>,
}

impl<T> Drop for IdleRetirementGuard<T> {
    fn drop(&mut self) {
        self.slot.inner.lock().idle_retiring = false;
    }
}

impl<T> Default for LifecycleSlot<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> LifecycleSlot<T> {
    pub(crate) fn new() -> Self {
        Self::with_admission(Arc::new(AdmissionGate::new()))
    }

    pub(in crate::dns) fn with_admission(admission: Arc<AdmissionGate>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(SlotInner {
                state: SlotState::Closed,
                generation: 0,
                idle_retiring: false,
            })),
            admission,
            init_count: AtomicUsize::new(0),
            close_count: AtomicUsize::new(0),
        }
    }

    #[cfg(test)]
    pub(crate) fn state(&self) -> LifecycleState {
        match &self.inner.lock().state {
            SlotState::Building { .. } => LifecycleState::Building,
            SlotState::Ready(_) => LifecycleState::Ready,
            SlotState::Closing { .. } | SlotState::Stopping(_) => LifecycleState::Closing,
            SlotState::Closed => LifecycleState::Closed,
        }
    }

    pub(crate) fn init_count(&self) -> usize {
        self.init_count.load(Ordering::SeqCst)
    }

    pub(crate) fn close_count(&self) -> usize {
        self.close_count.load(Ordering::SeqCst)
    }

    pub(crate) fn is_closed(&self) -> bool {
        matches!(self.inner.lock().state, SlotState::Closed)
    }

    pub(super) fn is_inactive(&self, unusable: impl FnOnce(&T) -> bool) -> bool {
        match &self.inner.lock().state {
            SlotState::Closed | SlotState::Closing { .. } | SlotState::Stopping(_) => true,
            SlotState::Ready(value) => unusable(value),
            SlotState::Building { .. } => false,
        }
    }

    async fn finish_close(&self, value: Arc<T>, teardown: Shared<BoxFuture<'static, ()>>) {
        teardown.await;
        let mut inner = self.inner.lock();
        if matches!(&inner.state, SlotState::Closing { value: current, .. } if Arc::ptr_eq(current, &value))
        {
            inner.state = SlotState::Closed;
            self.close_count.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// The reuse flag includes callers coalesced behind another caller's build.
    /// Acquiring a pool wrapper is not evidence of a physical connection.
    pub(crate) async fn acquire<F, Fut>(&self, build: F) -> anyhow::Result<(Arc<T>, bool)>
    where
        T: Send + Sync + 'static,
        F: FnOnce() -> Fut,
        Fut: Future<Output = anyhow::Result<T>> + Send + 'static,
    {
        let (mut result, generation, reused, _binding) = loop {
            let closing = {
                let mut inner = self.inner.lock();
                let generation = inner.generation;
                match &mut inner.state {
                    SlotState::Ready(value) => return Ok((Arc::clone(value), true)),
                    SlotState::Building {
                        result, waiters, ..
                    } => {
                        *waiters += 1;
                        break (result.clone(), generation, true, None);
                    }
                    SlotState::Closing { value, teardown } => {
                        (Some(value.clone()), teardown.clone())
                    }
                    SlotState::Stopping(teardown) => (None, teardown.clone()),
                    SlotState::Closed => {
                        let permit = self.admission.admit_builder().ok_or_else(cancelled)?;
                        let generation = generation
                            .checked_add(1)
                            .expect("DNS slot generation exhausted");
                        let weak = Arc::downgrade(&self.inner);
                        let gate = self.admission.clone();
                        let (send, result) = watch::channel(None);
                        let (observer, binding) =
                            honk_outbound::runtime::flow_observation::current()
                                .map(|o| o.detachable())
                                .unzip();
                        let init = build();
                        let task = OwnedTask::run(async move {
                            let _permit = permit;
                            let build = async move {
                                match observer {
                                    Some(observer) => observer.scope(init).await,
                                    None => {
                                        honk_outbound::runtime::flow_observation::without(init)
                                            .await
                                    }
                                }
                            };
                            let value = std::panic::AssertUnwindSafe(build)
                                .catch_unwind()
                                .await
                                .unwrap_or_else(|_| {
                                    gate.builder_failed.store(true, Ordering::Release);
                                    Err(anyhow::anyhow!("DNS transport builder panicked"))
                                });
                            if let Some(slot) = weak.upgrade() {
                                let mut inner = slot.lock();
                                if inner.generation == generation
                                    && matches!(inner.state, SlotState::Building { .. })
                                {
                                    let result = value.map(Arc::new).map_err(SharedError::fanout);
                                    inner.state = match &result {
                                        Ok(value) => SlotState::Ready(value.clone()),
                                        Err(_) => SlotState::Closed,
                                    };
                                    send.send_replace(Some(result));
                                    return None;
                                }
                            }
                            // The closer owns a late product through the builder's join.
                            value.ok()
                        });
                        inner.generation = generation;
                        inner.state = SlotState::Building {
                            task,
                            result: result.clone(),
                            waiters: 1,
                        };
                        self.init_count.fetch_add(1, Ordering::SeqCst);
                        crate::stats::record_dns_event(crate::stats::DnsStatEvent::TransportInit);
                        break (result, generation, false, binding);
                    }
                }
            };
            match closing {
                (Some(value), teardown) => self.finish_close(value, teardown).await,
                (None, teardown) => teardown.await,
            }
        };
        let _waiter = Waiter {
            inner: &self.inner,
            generation,
        };
        let value = result
            .wait_for(Option::is_some)
            .await
            .map_err(|_| cancelled())?
            .as_ref()
            .unwrap()
            .clone()?;
        Ok((value, reused))
    }

    pub(crate) fn with_value<R>(&self, inspect: impl FnOnce(&T) -> R) -> Option<R> {
        match &self.inner.lock().state {
            SlotState::Ready(value) | SlotState::Closing { value, .. } => Some(inspect(value)),
            _ => None,
        }
    }

    pub(crate) fn stop_build<F, Fut>(&self, idle_only: bool, close: F) -> Option<Teardown>
    where
        T: Send + Sync + 'static,
        F: FnOnce(Arc<T>) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let mut inner = self.inner.lock();
        self.stop_locked(&mut inner, idle_only, close)
    }

    fn stop_locked<F, Fut>(
        &self,
        inner: &mut SlotInner<T>,
        idle_only: bool,
        close: F,
    ) -> Option<Teardown>
    where
        T: Send + Sync + 'static,
        F: FnOnce(Arc<T>) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        match &inner.state {
            SlotState::Stopping(teardown) if !idle_only => return Some(teardown.clone()),
            SlotState::Building { waiters, .. } if !idle_only || *waiters == 0 => {}
            _ => return None,
        }
        let generation = inner.generation;
        let weak = Arc::downgrade(&self.inner);
        let gate = self.admission.clone();
        let SlotState::Building { task, .. } =
            std::mem::replace(&mut inner.state, SlotState::Closed)
        else {
            unreachable!()
        };
        task.abort();
        let teardown = async move {
            match task.join().await {
                Ok(Some(value)) => close(Arc::new(value)).await,
                Err(error) if error.is_panic() => {
                    gate.builder_failed.store(true, Ordering::Release)
                }
                _ => {}
            }
            if let Some(slot) = weak.upgrade() {
                let mut inner = slot.lock();
                if inner.generation == generation && matches!(inner.state, SlotState::Stopping(_)) {
                    inner.state = SlotState::Closed;
                }
            }
        }
        .boxed()
        .shared();
        inner.state = SlotState::Stopping(teardown.clone());
        Some(teardown)
    }

    pub(crate) async fn close<F, Fut>(&self, close: F)
    where
        T: Send + Sync + 'static,
        F: FnOnce(Arc<T>) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.close_observed(None, close).await;
    }

    /// A predicate restricts routine reaping to transports with no reusable
    /// session. Pressure may reclaim any unborrowed transport (`None`).
    pub(crate) fn retire_idle<F, Fut>(
        self: &Arc<Self>,
        is_empty: Option<fn(&T) -> bool>,
        close: F,
    ) -> Option<impl Future<Output = ()> + Send + 'static>
    where
        T: Send + Sync + 'static,
        F: FnOnce(Arc<T>) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let (value, teardown) = {
            let mut inner = self.inner.lock();
            if inner.idle_retiring {
                return None;
            }
            match &inner.state {
                SlotState::Building { .. } if is_empty.is_none() => {
                    let teardown = self.stop_locked(&mut inner, true, close)?;
                    crate::stats::record_dns_event(
                        crate::stats::DnsStatEvent::PressureRetiredTransport,
                    );
                    return Some(futures::future::Either::Left(teardown));
                }
                SlotState::Ready(value)
                    if Arc::strong_count(value) == 1
                        && is_empty.is_none_or(|is_empty| is_empty(value)) =>
                {
                    let value = Arc::clone(value);
                    let resource = Arc::clone(&value);
                    let teardown = async move { close(resource).await }.boxed().shared();
                    inner.state = SlotState::Closing {
                        value: Arc::clone(&value),
                        teardown: teardown.clone(),
                    };
                    inner.idle_retiring = true;
                    if is_empty.is_none() {
                        crate::stats::record_dns_event(
                            crate::stats::DnsStatEvent::PressureRetiredTransport,
                        );
                    }
                    (value, teardown)
                }
                SlotState::Closing { value, teardown } => {
                    let retiring = (Arc::clone(value), teardown.clone());
                    inner.idle_retiring = true;
                    retiring
                }
                SlotState::Building { .. }
                | SlotState::Stopping(_)
                | SlotState::Ready(_)
                | SlotState::Closed => {
                    return None;
                }
            }
        };
        let guard = IdleRetirementGuard {
            slot: Arc::clone(self),
        };
        Some(futures::future::Either::Right(async move {
            guard.slot.finish_close(value, teardown).await;
        }))
    }

    pub(crate) async fn retire<F, Fut>(&self, observed: &Arc<T>, close: F)
    where
        T: Send + Sync + 'static,
        F: FnOnce(Arc<T>) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        self.close_observed(Some(observed), close).await;
    }

    async fn close_observed<F, Fut>(&self, observed: Option<&Arc<T>>, close: F)
    where
        T: Send + Sync + 'static,
        F: FnOnce(Arc<T>) -> Fut + Send + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let (value, teardown) = {
            let mut inner = self.inner.lock();
            match &inner.state {
                SlotState::Ready(value) | SlotState::Closing { value, .. }
                    if observed.is_some_and(|seen| !Arc::ptr_eq(seen, value)) =>
                {
                    return;
                }
                SlotState::Ready(value) => {
                    let value = value.clone();
                    let resource = value.clone();
                    let teardown = async move { close(resource).await }.boxed().shared();
                    inner.state = SlotState::Closing {
                        value: value.clone(),
                        teardown: teardown.clone(),
                    };
                    (Some(value), teardown)
                }
                SlotState::Closing { value, teardown } => (Some(value.clone()), teardown.clone()),
                SlotState::Building { .. } | SlotState::Stopping(_) if observed.is_none() => {
                    (None, self.stop_locked(&mut inner, false, close).unwrap())
                }
                _ => return,
            }
        };
        match value {
            Some(value) => self.finish_close(value, teardown).await,
            None => teardown.await,
        }
    }
}

pub(super) fn attached() {
    if let Some(observer) = honk_outbound::runtime::flow_observation::current() {
        observer.publish(
            honk_outbound::runtime::flow_observation::FlowEvent::TransportAttached {
                server_addr: None,
                resolution_location:
                    honk_outbound::runtime::flow_observation::ResolutionLocation::Unknown,
            },
        );
    }
}

use honk_outbound::runtime::flow_observation::SessionEvent;

pub(super) struct SessionObservation {
    observer: Option<honk_outbound::runtime::flow_observation::FlowObserver>,
    finished: bool,
}

impl SessionObservation {
    pub(super) fn start() -> Self {
        Self {
            observer: honk_outbound::runtime::flow_observation::current(),
            finished: false,
        }
    }

    pub(super) fn record(&self, event: SessionEvent) {
        if let Some(observer) = &self.observer {
            observer.publish(honk_outbound::runtime::flow_observation::FlowEvent::Session(event));
        }
    }

    pub(super) fn finish<T>(
        mut self,
        result: anyhow::Result<T>,
        success: SessionEvent,
    ) -> anyhow::Result<T> {
        if self.observer.is_some() {
            self.record(match &result {
                Ok(_) => success,
                Err(error) => match honk_outbound::proxy::packet_rejection(error) {
                    Some(honk_outbound::proxy::PacketRejection::Cancelled) => {
                        SessionEvent::DnsSessionReadyCancelled
                    }
                    Some(_) => SessionEvent::DnsSessionReadyRefused,
                    None => SessionEvent::DnsSessionReadyFailed,
                },
            });
        }
        self.finished = true;
        result
    }
}

impl Drop for SessionObservation {
    fn drop(&mut self) {
        if !self.finished {
            self.record(SessionEvent::DnsSessionReadyCancelled);
        }
    }
}

pub(crate) struct SessionFailure<T> {
    session: std::sync::Weak<T>,
    error: anyhow::Error,
}

impl<T: 'static> SessionFailure<T> {
    pub(crate) fn new(session: Arc<T>, error: anyhow::Error) -> Self {
        Self {
            session: Arc::downgrade(&session),
            error,
        }
    }

    pub(crate) fn session(error: &anyhow::Error) -> Option<Arc<T>> {
        error
            .chain()
            .find_map(|source| source.downcast_ref::<Self>())
            .and_then(|failure| failure.session.upgrade())
    }
}

impl<T> std::fmt::Debug for SessionFailure<T> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(&self.error, formatter)
    }
}

impl<T> std::fmt::Display for SessionFailure<T> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.error, formatter)
    }
}

impl<T> std::error::Error for SessionFailure<T> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.error.as_ref())
    }
}

#[cfg(test)]
mod tests;
