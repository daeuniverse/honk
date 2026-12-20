//! Bounded UID attribution and bare TUN policy. One lookup per flow or intercepted datagram.

use crate::connection_tracker::{ConnectionTracker, NO_UID};
use crate::observe::flows::FlowGuard;
use parking_lot::{Condvar, Mutex};
use std::{
    collections::VecDeque,
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    thread,
};
use tokio::sync::oneshot;
use uuid::Uuid;

/// Returns the OS owner of an original (IANA protocol, client, destination) tuple.
/// The callback runs serially on a dedicated thread and must return independently of the plane.
/// `None` and `u32::MAX` both mean unknown.
pub type UidResolver = Arc<dyn Fn(u8, SocketAddr, SocketAddr) -> Option<u32> + Send + Sync>;

const OBSERVE_CAPACITY: usize = 256;
#[cfg(all(feature = "embedded", packet_datapath))]
const APP_CAPACITY: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EnqueueResult {
    Queued,
    Full,
    Closed,
}

struct Attribution {
    conn_id: Option<Uuid>,
    flow: Option<(Uuid, std::sync::Weak<crate::observe::flows::FlowStore>)>,
}

impl Attribution {
    fn apply(&self, tracker: &ConnectionTracker, uid: u32) {
        if uid == NO_UID {
            return;
        }
        if let Some(id) = self.conn_id {
            tracker.update_owner_uid(&id, uid);
        }
        if let Some((id, store)) = &self.flow
            && let Some(store) = store.upgrade()
        {
            store.set_uid(id, uid);
        }
    }
}

enum Target {
    Observe(Attribution),
    #[cfg(all(feature = "embedded", packet_datapath))]
    App(std::sync::Weak<app::Owner>),
}

struct Lookup {
    target: Target,
    proto: u8,
    src: SocketAddr,
    dst: SocketAddr,
}

#[derive(Default)]
struct QueueState {
    #[cfg(all(feature = "embedded", packet_datapath))]
    app: VecDeque<Lookup>,
    observe: VecDeque<Lookup>,
    closed: bool,
}

impl QueueState {
    fn is_empty(&self) -> bool {
        #[cfg(all(feature = "embedded", packet_datapath))]
        if !self.app.is_empty() {
            return false;
        }
        self.observe.is_empty()
    }

    fn pop_front(&mut self) -> (Option<Lookup>, bool) {
        #[cfg(all(feature = "embedded", packet_datapath))]
        if let Some(job) = self.app.pop_front() {
            return (Some(job), true);
        }
        (self.observe.pop_front(), false)
    }

    fn clear_on_close(&mut self) {
        self.observe.clear();
        #[cfg(all(feature = "embedded", packet_datapath))]
        for job in self.app.drain(..) {
            if let Target::App(owner) = job.target
                && let Some(owner) = owner.upgrade()
            {
                owner.finish_unknown();
            }
        }
    }
}

struct SharedQueue {
    state: Mutex<QueueState>,
    wake: Condvar,
    #[cfg(all(feature = "embedded", packet_datapath))]
    space_notify: Arc<tokio::sync::Notify>,
    dropped: AtomicU64,
}

#[derive(Clone)]
pub(super) struct Admission(Arc<SharedQueue>);

impl Admission {
    pub(super) fn submit(
        &self,
        conn_id: Option<Uuid>,
        flow: Option<&Arc<FlowGuard>>,
        proto: u8,
        src: SocketAddr,
        dst: SocketAddr,
    ) {
        if conn_id.is_none() && flow.is_none() {
            return;
        }
        self.enqueue(Lookup {
            target: Target::Observe(Attribution {
                conn_id,
                flow: flow.map(|flow| flow.uid_target()),
            }),
            proto,
            src,
            dst,
        });
    }

    fn enqueue(&self, job: Lookup) -> EnqueueResult {
        let mut queue = self.0.state.lock();
        if queue.closed {
            return EnqueueResult::Closed;
        }
        match &job.target {
            Target::Observe(_) => {
                if queue.observe.len() >= OBSERVE_CAPACITY {
                    drop(queue);
                    if self.0.dropped.fetch_add(1, Ordering::Relaxed) == 0 {
                        tracing::debug!(
                            capacity = OBSERVE_CAPACITY,
                            "connection UID lookup queue full; dropping attribution"
                        );
                    }
                    return EnqueueResult::Full;
                }
                queue.observe.push_back(job);
            }
            #[cfg(all(feature = "embedded", packet_datapath))]
            Target::App(_) => {
                if queue.app.len() >= APP_CAPACITY {
                    drop(queue);
                    if self.0.dropped.fetch_add(1, Ordering::Relaxed) == 0 {
                        tracing::debug!(
                            capacity = APP_CAPACITY,
                            "app UID lookup queue full; deferring lookup"
                        );
                    }
                    return EnqueueResult::Full;
                }
                queue.app.push_back(job);
            }
        }
        self.0.wake.notify_one();
        EnqueueResult::Queued
    }
}

pub(super) struct Worker {
    pub(super) admission: Option<Admission>,
    queue: Arc<SharedQueue>,
    finished: oneshot::Receiver<()>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Worker {
    pub(super) fn start(
        resolver: UidResolver,
        tracker: Arc<ConnectionTracker>,
        #[cfg(all(feature = "embedded", packet_datapath))] hooks: Option<crate::embed::ThreadHooks>,
    ) -> io::Result<Self> {
        let queue = Arc::new(SharedQueue {
            state: Mutex::new(QueueState::default()),
            wake: Condvar::new(),
            #[cfg(all(feature = "embedded", packet_datapath))]
            space_notify: Arc::new(tokio::sync::Notify::new()),
            dropped: AtomicU64::new(0),
        });
        let worker_queue = Arc::clone(&queue);
        let (done, finished) = oneshot::channel();
        let thread = thread::Builder::new()
            .name("honk-uid".into())
            .spawn(move || {
                #[cfg(all(feature = "embedded", packet_datapath))]
                let _attach = hooks.as_ref().map(crate::embed::ThreadHooks::enter);
                loop {
                    let (job, popped_app) = {
                        let mut state = worker_queue.state.lock();
                        while state.is_empty() && !state.closed {
                            worker_queue.wake.wait(&mut state);
                        }
                        if state.closed {
                            break;
                        }
                        state.pop_front()
                    };
                    #[cfg(all(feature = "embedded", packet_datapath))]
                    if popped_app {
                        worker_queue.space_notify.notify_waiters();
                    }
                    #[cfg(not(all(feature = "embedded", packet_datapath)))]
                    let _ = popped_app;
                    let Some(job) = job else {
                        continue;
                    };
                    let resolve = || resolver(job.proto, job.src, job.dst).unwrap_or(NO_UID);
                    match job.target {
                        Target::Observe(target) => target.apply(&tracker, resolve()),
                        #[cfg(all(feature = "embedded", packet_datapath))]
                        Target::App(owner) => {
                            if let Some(owner) = owner.upgrade()
                                && owner.uid().is_none()
                            {
                                owner.complete(resolve(), &tracker);
                            }
                        }
                    }
                }
                drop(resolver);
                let _ = done.send(());
            })?;
        Ok(Self {
            admission: Some(Admission(Arc::clone(&queue))),
            queue,
            finished,
            thread: Some(thread),
        })
    }

    fn close(&mut self) {
        self.admission = None;
        let mut state = self.queue.state.lock();
        state.closed = true;
        state.clear_on_close();
        self.queue.wake.notify_all();
        #[cfg(all(feature = "embedded", packet_datapath))]
        self.queue.space_notify.notify_waiters();
    }

    pub(super) async fn stop(&mut self) {
        self.close();
        let _ = (&mut self.finished).await;
        if let Some(thread) = self.thread.take() {
            let _ = tokio::task::spawn_blocking(move || {
                if thread.join().is_err() {
                    tracing::warn!("connection UID resolver thread panicked");
                }
            })
            .await;
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.close();
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
        {
            tracing::warn!("connection UID resolver thread panicked");
        }
    }
}

#[cfg(all(feature = "embedded", packet_datapath))]
pub(crate) mod app {
    use super::*;
    use crate::connection_tracker::{CloseAction, CloseSignal};
    use std::{
        collections::{HashMap, HashSet},
        sync::{OnceLock, atomic::AtomicU8},
        time::Duration,
    };
    use tokio::{sync::watch, time::timeout};

    const RESOLVE_TIMEOUT: Duration = Duration::from_secs(2);
    const FULL_RETRY_INTERVAL: Duration = Duration::from_millis(5);
    const REPLACE_CONCURRENCY: usize = 64;
    const OWNER_IDLE: u8 = 0;
    const OWNER_ENQUEUING: u8 = 1;
    const OWNER_IN_FLIGHT: u8 = 2;
    const OWNER_DONE: u8 = 3;

    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub enum AppAction {
        #[default]
        HonkPolicy,
        Direct,
    }

    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    pub enum AppRoutingMode {
        /// Listed owners bypass DNS interception and all honk rules.
        #[default]
        BypassListed,
        /// Only listed known owners go through honk (not necessarily a proxy).
        ProxyOnlyListed,
    }

    #[derive(Clone, Debug, Default, Eq, PartialEq)]
    pub struct AppRoutingPolicy {
        pub mode: AppRoutingMode,
        pub uids: HashSet<u32>,
        /// Both missing owners and u32::MAX use this action. Defaults to HonkPolicy.
        pub unknown_uid: AppAction,
    }

    impl AppRoutingPolicy {
        pub fn action(&self, uid: Option<u32>) -> AppAction {
            let Some(uid) = uid.filter(|&uid| uid != NO_UID) else {
                return self.unknown_uid;
            };
            if self.uids.contains(&uid) == (self.mode == AppRoutingMode::BypassListed) {
                AppAction::Direct
            } else {
                AppAction::HonkPolicy
            }
        }
    }

    // The first consumer may be observation, admission or a switch from disabled.
    // All three use the same bounded, joined honk-uid queue. No resolver on the pump.
    pub(super) struct Owner {
        port: Option<Admission>,
        tuple: (u8, SocketAddr, SocketAddr),
        state: AtomicU8,
        result: watch::Sender<Option<u32>>,
        target: OnceLock<Attribution>,
    }

    impl Owner {
        pub(super) fn start(self: &Arc<Self>) -> EnqueueResult {
            loop {
                match self.state.compare_exchange(
                    OWNER_IDLE,
                    OWNER_ENQUEUING,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        let (proto, src, dst) = self.tuple;
                        let outcome = self.port.as_ref().map_or(EnqueueResult::Closed, |port| {
                            port.enqueue(Lookup {
                                proto,
                                src,
                                dst,
                                target: Target::App(Arc::downgrade(self)),
                            })
                        });
                        match outcome {
                            EnqueueResult::Queued => {
                                let _ = self.state.compare_exchange(
                                    OWNER_ENQUEUING,
                                    OWNER_IN_FLIGHT,
                                    Ordering::Release,
                                    Ordering::Relaxed,
                                );
                            }
                            EnqueueResult::Full => {
                                self.state.store(OWNER_IDLE, Ordering::Release);
                            }
                            EnqueueResult::Closed => {
                                self.finish_unknown();
                            }
                        }
                        return outcome;
                    }
                    Err(OWNER_ENQUEUING) => std::hint::spin_loop(),
                    Err(OWNER_IN_FLIGHT) => return EnqueueResult::Queued,
                    Err(_) => return EnqueueResult::Closed,
                }
            }
        }

        pub(super) fn uid(&self) -> Option<u32> {
            *self.result.borrow()
        }

        pub(super) fn finish_unknown(&self) {
            self.state.store(OWNER_DONE, Ordering::Release);
            self.result.send_if_modified(|v| {
                if v.is_none() {
                    *v = Some(NO_UID);
                    true
                } else {
                    false
                }
            });
        }

        pub(super) fn complete(&self, uid: u32, tracker: &ConnectionTracker) {
            // Never change a decision or relabel a flow after its deadline.
            self.state.store(OWNER_DONE, Ordering::Release);
            if self.result.send_if_modified(|v| {
                if v.is_none() {
                    *v = Some(uid);
                    true
                } else {
                    false
                }
            }) && let Some(target) = self.target.get()
            {
                target.apply(tracker, uid);
            }
        }

        pub(super) async fn resolve(self: &Arc<Self>) -> u32 {
            if let Some(uid) = self.uid() {
                return uid;
            }
            let deadline = tokio::time::Instant::now() + RESOLVE_TIMEOUT;
            let mut rx = self.result.subscribe();
            loop {
                if let Some(uid) = *rx.borrow_and_update() {
                    return uid;
                }
                // Register space notification before enqueueing so a worker pop racing
                // between `Full` and awaiting cannot stall retries.
                let space = self
                    .port
                    .as_ref()
                    .map(|port| port.0.space_notify.notified());
                tokio::pin!(space);
                if let Some(notified) = space.as_mut().as_pin_mut() {
                    notified.enable();
                }
                match self.start() {
                    EnqueueResult::Queued => {
                        if tokio::time::timeout_at(deadline, rx.wait_for(Option::is_some))
                            .await
                            .is_err()
                        {
                            self.finish_unknown();
                        }
                        return self.uid().unwrap_or(NO_UID);
                    }
                    EnqueueResult::Closed => {
                        return self.uid().unwrap_or(NO_UID);
                    }
                    EnqueueResult::Full => {
                        let now = tokio::time::Instant::now();
                        if now >= deadline {
                            self.finish_unknown();
                            return self.uid().unwrap_or(NO_UID);
                        }
                        let retry_at = deadline.min(now + FULL_RETRY_INTERVAL);
                        tokio::select! {
                            biased;
                            changed = rx.wait_for(Option::is_some) => {
                                if changed.is_ok() {
                                    return self.uid().unwrap_or(NO_UID);
                                }
                            }
                            _ = async {
                                if let Some(notified) = space.as_mut().as_pin_mut() {
                                    let _ = tokio::time::timeout_at(retry_at, notified).await;
                                } else {
                                    tokio::time::sleep_until(retry_at).await;
                                }
                            } => {}
                        }
                    }
                }
            }
        }
    }

    // Per-owner heap charge: record and lookup, two watch cells, Arc headers and
    // map entry (including churn). Task futures are charged by TaskRegistry.
    pub(in crate::control) const FLOW_BYTES: usize =
        size_of::<Owner>() + size_of::<Decision>() + 512;

    #[derive(Default)]
    struct State {
        policy: Option<Arc<AppRoutingPolicy>>,
        next: u64,
        active: HashMap<u64, Arc<Decision>>,
    }

    #[derive(Default)]
    pub(crate) struct AppRouting(Mutex<State>, AtomicU64);

    pub(in crate::control) struct Decision {
        generation: u64,
        pub(super) owner: Arc<Owner>,
        action: AppAction,
        pub(in crate::control) stop: Arc<CloseSignal>,
        udp: OnceLock<CloseAction>,
    }

    // Only the exact TCP retirement cell, DNS task or UDP incarnation (including
    // initializer and tombstone) owns this guard, never the optional API row.
    pub(in crate::control) struct AppFlow {
        routes: Arc<AppRouting>,
        id: u64,
        pub(in crate::control) decision: Arc<Decision>,
    }

    impl AppFlow {
        // Replacement publishes before resolving owners. Do not wait for that lookup
        // or acquire the UID publication mutex under a packet scope lock.
        pub(in crate::control) fn current(&self) -> bool {
            !self.decision.stop.is_closing()
                && self.decision.generation == self.routes.1.load(Ordering::Acquire)
        }
    }

    impl Drop for AppFlow {
        fn drop(&mut self) {
            self.routes.0.lock().active.remove(&self.id);
            self.decision.stop.finish(true);
        }
    }

    /// The two candidate races poll their dials inline (including direct UDP bind).
    /// Scope the actual race, not unrelated work or a parent of a spawned task.
    pub(in crate::control) async fn dial<F: Future>(
        decision: Option<&Decision>,
        operation: F,
    ) -> F::Output {
        if decision.is_some_and(Decision::direct) {
            honk_outbound::proxy::SocketPurpose::AppDirect
                .scope(operation)
                .await
        } else {
            operation.await
        }
    }

    impl Decision {
        pub(in crate::control) fn direct(&self) -> bool {
            self.action == AppAction::Direct
        }

        pub(in crate::control) fn uid(&self) -> u32 {
            self.owner.uid().unwrap_or(NO_UID)
        }

        pub(in crate::control) fn attribute(&self, flow: Option<&Arc<FlowGuard>>) {
            if let Some(flow) = flow
                && self.uid() != NO_UID
            {
                let (id, store) = flow.uid_target();
                if let Some(store) = store.upgrade() {
                    store.set_uid(&id, self.uid());
                }
            }
        }

        pub(in crate::control) fn registered(
            &self,
            tracker: &ConnectionTracker,
            conn_id: Option<Uuid>,
            flow: Option<&Arc<FlowGuard>>,
        ) {
            if conn_id.is_none() && flow.is_none() {
                return;
            }
            let target = self.owner.target.get_or_init(|| Attribution {
                conn_id,
                flow: flow.map(|f| f.uid_target()),
            });
            let _ = self.owner.start();
            target.apply(tracker, self.uid());
        }

        pub(in crate::control) fn bind_udp(&self, action: CloseAction) {
            // A DNS datagram can acquire its endpoint after publication raced it.
            let action = self.udp.get_or_init(|| action);
            if self.stop.is_closing() {
                action.close();
            }
        }

        pub(in crate::control) async fn run<F: Future>(&self, operation: F) -> Option<F::Output> {
            tokio::select! { biased;
                () = self.stop.cancelled() => None,
                result = operation => Some(result),
            }
        }
    }

    impl AppRouting {
        pub(in crate::control) async fn admit(
            self: &Arc<Self>,
            port: Option<&Admission>,
            tuple: (u8, SocketAddr, SocketAddr),
        ) -> AppFlow {
            let owner = Arc::new(Owner {
                port: port.cloned(),
                tuple,
                state: AtomicU8::new(OWNER_IDLE),
                result: watch::channel(None).0,
                target: OnceLock::new(),
            });
            loop {
                {
                    let mut state = self.0.lock();
                    let action = match &state.policy {
                        None => Some(AppAction::HonkPolicy),
                        Some(policy) => owner.uid().map(|uid| policy.action(Some(uid))),
                    };
                    if let Some(action) = action {
                        // Selecting and publishing the owner linearize together, after
                        // any blocking lookup and against the newest generation.
                        state.next += 1;
                        let id = state.next;
                        let decision = Arc::new(Decision {
                            generation: self.1.load(Ordering::Relaxed),
                            owner,
                            action,
                            stop: CloseSignal::new(),
                            udp: OnceLock::new(),
                        });
                        state.active.insert(id, decision.clone());
                        return AppFlow {
                            routes: self.clone(),
                            id,
                            decision,
                        };
                    }
                }
                owner.resolve().await;
            }
        }

        /// Clear the active policy on tunnel teardown so a subsequent session
        /// never inherits a prior session's `BypassListed` / `ProxyOnlyListed`.
        pub(crate) fn clear(&self) {
            let mut state = self.0.lock();
            self.1.fetch_add(1, Ordering::Release);
            state.policy = None;
        }

        // Serialized by app_policy_swap. Never call into the UDP table or wait
        // for any owner while holding the publication lock (including on shutdown).
        pub(crate) async fn replace(
            &self,
            policy: Option<AppRoutingPolicy>,
            mut stop_rx: Option<watch::Receiver<u64>>,
        ) -> anyhow::Result<u64> {
            use futures::StreamExt;
            let policy = policy.map(Arc::new);
            let (generation, previous) = {
                let mut state = self.0.lock();
                if stop_rx
                    .as_ref()
                    .is_some_and(|rx| rx.has_changed().unwrap_or(true))
                {
                    anyhow::bail!("tunnel stopped before app policy publication");
                }
                let generation = self.1.fetch_add(1, Ordering::Release) + 1;
                state.policy = policy.clone();
                (
                    generation,
                    state.active.values().cloned().collect::<Vec<_>>(),
                )
            };
            let drain =
                futures::stream::iter(previous).for_each_concurrent(REPLACE_CONCURRENCY, |old| {
                    let policy = policy.clone();
                    async move {
                        let action = match &policy {
                            None => AppAction::HonkPolicy,
                            Some(policy) => policy.action(Some(old.owner.resolve().await)),
                        };
                        if action != old.action || old.stop.is_closing() {
                            if old.stop.claim()
                                && let Some(endpoint) = old.udp.get()
                            {
                                endpoint.close();
                            }
                            old.stop.completed().await;
                        }
                    }
                });
            let drain = timeout(Duration::from_secs(8), drain);
            let result = match stop_rx.as_mut() {
                Some(stop_rx) => {
                    tokio::select! {
                        biased;
                        _ = stop_rx.changed() => {
                            anyhow::bail!(
                                "tunnel stopped during app policy {generation} retirement"
                            );
                        }
                        result = drain => result,
                    }
                }
                None => drain.await,
            };
            result.map_err(|_| {
                anyhow::anyhow!("app policy {generation} published but retirement did not finish")
            })?;
            anyhow::ensure!(
                stop_rx
                    .as_ref()
                    .is_none_or(|rx| !rx.has_changed().unwrap_or(true)),
                "tunnel stopped during app policy {generation} retirement"
            );
            Ok(generation)
        }
    }
}

#[cfg(test)]
pub(in crate::control) mod tests {
    use super::*;
    use crate::control::tests::support::control_plane;
    use serde_json::Value;
    use std::{
        sync::mpsc,
        time::{Duration, Instant, SystemTime},
    };
    use tokio::time::timeout;

    const WAIT: Duration = Duration::from_secs(5);
    pub(in crate::control) type Call = (u8, SocketAddr, SocketAddr, mpsc::Sender<Option<u32>>);

    pub(in crate::control) fn gated_resolver()
    -> (UidResolver, tokio::sync::mpsc::UnboundedReceiver<Call>) {
        let (tx, calls) = tokio::sync::mpsc::unbounded_channel();
        (
            Arc::new(move |proto, src, dst| {
                let (answer, result) = mpsc::channel();
                tx.send((proto, src, dst, answer)).ok()?;
                result.recv_timeout(WAIT).ok().flatten()
            }),
            calls,
        )
    }

    #[tokio::test]
    async fn full_queue_and_late_results_never_relabel_a_reused_tuple() -> anyhow::Result<()> {
        use crate::connection_tracker::ConnectionEntry;
        use crate::observe::test_support::EventCounts;
        use crate::observe::{
            flows::FlowStore,
            vocab::{ConnectionState, Network},
        };

        timeout(Duration::from_secs(15), async {
            let mut plane = control_plane(honk_config::Config::default());
            let (resolver, mut calls) = gated_resolver();
            plane.set_uid_resolver(Some(resolver));
            let port = plane.spawn_handle().uid.unwrap();
            let tracker = plane.connection_tracker();
            let instance = Uuid::new_v4().to_string();
            let store = Arc::new(FlowStore::new(
                instance.clone(),
                Arc::new(EventCounts::default()),
            ));
            let src = "127.0.0.1:31000".parse()?;
            let dst = "127.0.0.1:443".parse()?;
            let register = || {
                let flow = Arc::new(store.begin(Network::Tcp, src, dst).unwrap());
                let id = tracker.register(ConnectionEntry {
                    id: flow.key,
                    source: src,
                    src_mac: None,
                    destination: dst,
                    owner_uid: NO_UID.into(),
                    has_flow: true,
                    rule_traffic: None,
                    routed_outbound: None,
                    proxy: "direct".into(),
                    rule: String::new(),
                    rule_payload: String::new(),
                    chains: Vec::new(),
                    upload: Arc::default(),
                    download: Arc::default(),
                    start_time: Instant::now(),
                    started_at: SystemTime::now(),
                    domain: None,
                    network: "tcp",
                    process: None,
                    process_path: None,
                });
                (id, flow)
            };
            let (old_id, old) = register();
            port.submit(None, None, 17, src, dst);
            port.submit(Some(old_id), Some(&old), 6, src, dst);
            let (proto, _, _, delayed) = calls.recv().await.unwrap();
            assert_eq!(proto, 6);
            tracker.remove(&old_id);
            old.finish(ConnectionState::Closed, "relay_finished");
            let (reused_id, reused) = register();
            let (miss_id, miss) = register();
            let (sentinel_id, sentinel) = register();
            let (good_id, good) = register();
            for i in 0..OBSERVE_CAPACITY {
                let (id, flow) = match i {
                    0 => (Some(miss_id), Some(&miss)),
                    1 => (Some(sentinel_id), Some(&sentinel)),
                    2 => (None, Some(&good)),
                    _ => (Some(good_id), None),
                };
                port.submit(id, flow, 6, src, dst);
            }
            port.submit(Some(reused_id), Some(&reused), 6, src, dst);
            delayed.send(Some(123)).unwrap();
            for i in 0..OBSERVE_CAPACITY {
                let (proto, _, _, answer) = calls.recv().await.unwrap();
                assert_eq!(proto, 6);
                if i == 0 {
                    port.submit(Some(Uuid::new_v4()), None, 17, src, dst);
                }
                answer
                    .send(match i {
                        0 => None,
                        1 => Some(NO_UID),
                        2 => Some(0),
                        _ => Some(7),
                    })
                    .unwrap();
            }
            let (proto, _, _, barrier) = calls.recv().await.unwrap();
            assert_eq!(
                proto, 17,
                "the overflow submission must never reach the resolver"
            );
            let rows = tracker.snapshot();
            for (id, flow) in [
                (reused_id, &reused),
                (miss_id, &miss),
                (sentinel_id, &sentinel),
            ] {
                assert_eq!(
                    rows.iter()
                        .find(|entry| entry.id == id.to_string())
                        .unwrap()
                        .owner_uid,
                    None
                );
                assert_eq!(
                    store.test_detail(flow.id())["input"].get("uid"),
                    Some(&Value::Null)
                );
            }
            assert_eq!(
                store.test_detail(old.id())["input"].get("uid"),
                Some(&Value::Null)
            );
            assert_eq!(
                rows.iter()
                    .find(|entry| entry.id == good_id.to_string())
                    .unwrap()
                    .owner_uid,
                Some(7)
            );
            assert_eq!(store.test_detail(good.id())["input"]["uid"], 0);
            for _ in 0..OBSERVE_CAPACITY {
                port.submit(Some(good_id), None, 6, src, dst);
            }
            {
                let mut stop = std::pin::pin!(plane.finalize_userspace_shutdown());
                assert!(futures::poll!(&mut stop).is_pending());
            }
            assert!(
                plane.uid_worker.is_some(),
                "a cancelled shutdown must retain the join"
            );
            barrier.send(None).unwrap();
            plane.finalize_userspace_shutdown().await?;
            assert!(plane.uid_worker.is_none() && calls.recv().await.is_none());
            Ok(())
        })
        .await?
    }

    #[tokio::test]
    async fn clear_and_drop_join_the_resolver_with_an_outstanding_admission_handle() {
        timeout(Duration::from_secs(15), async {
            for clear in [false, true] {
                let mut plane = control_plane(honk_config::Config::default());
                let (resolver, mut calls) = gated_resolver();
                plane.set_uid_resolver(Some(resolver));
                let port = plane.spawn_handle().uid.unwrap();
                let queue = Arc::clone(&plane.uid_worker.as_ref().unwrap().queue);
                let addr = "127.0.0.1:1".parse().unwrap();
                port.submit(Some(Uuid::new_v4()), None, 6, addr, addr);
                let (_, _, _, release) = calls.recv().await.unwrap();
                let teardown = tokio::task::spawn_blocking(move || {
                    if clear {
                        plane.set_uid_resolver(None);
                        assert!(plane.uid_worker.is_none());
                    }
                    drop(plane);
                });
                while !queue.state.lock().closed {
                    tokio::task::yield_now().await;
                }
                assert!(!teardown.is_finished());
                release.send(None).unwrap();
                teardown.await.unwrap();
                assert!(calls.is_closed());
                port.submit(Some(Uuid::new_v4()), None, 6, addr, addr);
                assert!(calls.recv().await.is_none());
            }
        })
        .await
        .unwrap();
    }

    #[cfg(all(feature = "embedded", packet_datapath))]
    #[tokio::test]
    async fn app_publication_precedes_exact_drain_and_pending_lookup_uses_latest() {
        use app::{AppAction::*, AppRoutingMode, AppRoutingPolicy};
        let policy = AppRoutingPolicy {
            mode: AppRoutingMode::ProxyOnlyListed,
            uids: [0, NO_UID].into(),
            ..Default::default()
        };
        assert_eq!(policy.action(Some(0)), HonkPolicy);
        assert_eq!(policy.action(Some(42)), Direct);
        assert_eq!(policy.action(Some(NO_UID)), HonkPolicy);
        assert_eq!(policy.action(None), HonkPolicy);
        let mut plane = control_plane(honk_config::Config::default());
        let (resolver, mut calls) = gated_resolver();
        plane.set_uid_resolver(Some(resolver));
        let handle = plane.spawn_handle();
        let routes = &handle.connection_tracker.app_routes;
        routes
            .replace(Some(AppRoutingPolicy::default()), None)
            .await
            .unwrap();
        let tuple = (
            17,
            "192.0.2.7:4321".parse().unwrap(),
            "198.51.100.2:53".parse().unwrap(),
        );
        let mut pending = std::pin::pin!(routes.admit(handle.uid.as_ref(), tuple));
        assert!(futures::poll!(&mut pending).is_pending());
        let (proto, src, dst, reply) = timeout(WAIT, calls.recv()).await.unwrap().unwrap();
        assert_eq!((proto, src, dst), tuple);
        routes.replace(Some(policy.clone()), None).await.unwrap();
        reply.send(Some(42)).unwrap();
        let old = pending.await;
        assert!(old.decision.direct());
        let mut switch = std::pin::pin!(routes.replace(
            Some(AppRoutingPolicy {
                unknown_uid: Direct,
                ..Default::default()
            }),
            None,
        ));
        assert!(
            futures::poll!(&mut switch).is_pending(),
            "replacement returned before exact retirement"
        );
        assert!(old.decision.stop.is_closing());
        let new = routes.admit(None, tuple).await;
        assert!(new.decision.direct());
        drop(old);
        assert_eq!(timeout(WAIT, switch).await.unwrap().unwrap(), 3);
        assert!(!new.decision.stop.is_closing());
        assert!(calls.try_recv().is_err());
    }

    #[cfg(all(feature = "embedded", packet_datapath))]
    #[tokio::test]
    async fn app_policy_enable_with_700_active_flows_zero_spurious_no_uid() {
        use app::{AppAction::*, AppRoutingMode, AppRoutingPolicy};
        timeout(Duration::from_secs(15), async {
            let mut plane = control_plane(honk_config::Config::default());
            plane.set_uid_resolver(Some(Arc::new(|_, src, _| {
                Some(10_000 + u32::from(src.port()))
            })));
            let handle = plane.spawn_handle();
            let routes = &handle.connection_tracker.app_routes;
            let dst: SocketAddr = "198.51.100.2:443".parse().unwrap();
            let mut active = Vec::with_capacity(700);
            for i in 0..700u16 {
                let src: SocketAddr = ([192, 0, 2, 7], 20_000 + i).into();
                active.push(routes.admit(handle.uid.as_ref(), (6, src, dst)).await);
            }
            // Policy is None, so none of the 700 flows resolved UID yet.
            assert!(active.iter().all(|f| f.decision.uid() == NO_UID));
            let policy = AppRoutingPolicy {
                mode: AppRoutingMode::BypassListed,
                uids: [99_999].into(),
                unknown_uid: Direct,
            };
            let generation = routes.replace(Some(policy), None).await.unwrap();
            assert_eq!(generation, 1);
            // Every one of the 700 flows (> APP_CAPACITY = 512) must resolve its true UID
            // with zero spurious NO_UID and zero erroneous closes.
            for (i, flow) in active.iter().enumerate() {
                let expected = 10_000 + 20_000 + i as u32;
                assert_eq!(
                    flow.decision.uid(),
                    expected,
                    "flow {i} latched spurious UID under >512 backlog"
                );
                assert!(
                    !flow.decision.stop.is_closing(),
                    "flow {i} was erroneously retired as unknown_uid"
                );
            }
            drop(active);
            plane.finalize_userspace_shutdown().await.unwrap();
        })
        .await
        .expect("700-flow app policy enable stalled");
    }

    #[cfg(all(feature = "embedded", packet_datapath))]
    #[tokio::test]
    async fn uid_queue_full_retries_without_latching_no_uid() {
        timeout(Duration::from_secs(15), async {
            let mut plane = control_plane(honk_config::Config::default());
            let (resolver, mut calls) = gated_resolver();
            plane.set_uid_resolver(Some(resolver));
            let handle = plane.spawn_handle();
            let routes = &handle.connection_tracker.app_routes;
            let dst: SocketAddr = "198.51.100.9:443".parse().unwrap();

            // 1. Occupy the single honk-uid worker thread on flow 0.
            let first = routes
                .admit(
                    handle.uid.as_ref(),
                    (6, ([192, 0, 2, 7], 30_000).into(), dst),
                )
                .await;
            assert_eq!(first.decision.owner.start(), EnqueueResult::Queued);
            let (_, _, _, first_reply) = timeout(WAIT, calls.recv()).await.unwrap().unwrap();

            // 2. Fill the entire APP_CAPACITY (512) app queue while the worker is blocked.
            let mut queued = Vec::with_capacity(APP_CAPACITY);
            for i in 1..=APP_CAPACITY {
                let src: SocketAddr = ([192, 0, 2, 7], 30_000 + i as u16).into();
                let flow = routes.admit(handle.uid.as_ref(), (6, src, dst)).await;
                assert_eq!(flow.decision.owner.start(), EnqueueResult::Queued);
                queued.push(flow);
            }

            // 3. Flow 513 hits Full; resolve() must wait on space_notify and retry WITHOUT latching NO_UID.
            let overflow = routes
                .admit(
                    handle.uid.as_ref(),
                    (6, ([192, 0, 2, 7], 40_513).into(), dst),
                )
                .await;
            let overflow_owner = Arc::clone(&overflow.decision.owner);
            let resolve_task = tokio::spawn(async move { overflow_owner.resolve().await });
            for _ in 0..5 {
                tokio::task::yield_now().await;
            }
            assert!(
                overflow.decision.owner.uid().is_none(),
                "overflow owner must not permanently latch NO_UID when app queue is full"
            );
            assert!(!resolve_task.is_finished());

            // 4. Unblock worker and drain all 512 queued items + the retried overflow item.
            first_reply.send(Some(5000)).unwrap();
            for _ in 0..APP_CAPACITY {
                let (_, _, _, answer) = timeout(WAIT, calls.recv()).await.unwrap().unwrap();
                answer.send(Some(6000)).unwrap();
            }
            let (_, src_513, _, answer_513) = timeout(WAIT, calls.recv()).await.unwrap().unwrap();
            assert_eq!(src_513.port(), 40_513);
            answer_513.send(Some(7777)).unwrap();
            assert_eq!(timeout(WAIT, resolve_task).await.unwrap().unwrap(), 7777);
            assert_eq!(overflow.decision.uid(), 7777);

            // 5. Closing the worker must immediately unblock resolve() with NO_UID (no 2s stall).
            let closed_flow = routes
                .admit(
                    handle.uid.as_ref(),
                    (6, ([192, 0, 2, 7], 40_999).into(), dst),
                )
                .await;
            plane.set_uid_resolver(None);
            let started = Instant::now();
            assert_eq!(closed_flow.decision.owner.resolve().await, NO_UID);
            assert!(
                started.elapsed() < Duration::from_millis(200),
                "closed worker stalled Owner::resolve(): {:?}",
                started.elapsed()
            );
            drop((first, queued, overflow, closed_flow));
            plane.finalize_userspace_shutdown().await.unwrap();
        })
        .await
        .expect("uid queue overflow/retry test stalled");
    }
}
