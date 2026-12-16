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

const CAPACITY: usize = 256;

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
    items: VecDeque<Lookup>,
    closed: bool,
}

struct SharedQueue {
    state: Mutex<QueueState>,
    wake: Condvar,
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

    fn enqueue(&self, job: Lookup) -> bool {
        let mut queue = self.0.state.lock();
        if queue.closed {
            return false;
        }
        if queue.items.len() >= CAPACITY {
            drop(queue);
            if self.0.dropped.fetch_add(1, Ordering::Relaxed) == 0 {
                tracing::debug!(
                    capacity = CAPACITY,
                    "connection UID lookup queue full; dropping attribution"
                );
            }
            return false;
        }
        queue.items.push_back(job);
        self.0.wake.notify_one();
        true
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
                    let job = {
                        let mut state = worker_queue.state.lock();
                        while state.items.is_empty() && !state.closed {
                            worker_queue.wake.wait(&mut state);
                        }
                        if state.closed {
                            break;
                        }
                        state.items.pop_front()
                    };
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
        state.items.clear();
        self.queue.wake.notify_all();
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
        sync::{Once, OnceLock},
        time::Duration,
    };
    use tokio::{sync::watch, time::timeout};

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
        started: Once,
        result: watch::Sender<Option<u32>>,
        target: OnceLock<Attribution>,
    }

    impl Owner {
        fn start(self: &Arc<Self>) {
            self.started.call_once(|| {
                let (proto, src, dst) = self.tuple;
                if !self.port.as_ref().is_some_and(|port| {
                    port.enqueue(Lookup {
                        proto,
                        src,
                        dst,
                        target: Target::App(Arc::downgrade(self)),
                    })
                }) {
                    self.result.send_replace(Some(NO_UID));
                }
            });
        }

        pub(super) fn uid(&self) -> Option<u32> {
            *self.result.borrow()
        }

        pub(super) fn complete(&self, uid: u32, tracker: &ConnectionTracker) {
            // Never change a decision or relabel a flow after its deadline.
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

        async fn resolve(self: &Arc<Self>) -> u32 {
            if let Some(uid) = self.uid() {
                return uid;
            }
            self.start();
            let mut rx = self.result.subscribe();
            if timeout(Duration::from_secs(2), rx.wait_for(Option::is_some))
                .await
                .is_err()
            {
                self.result.send_modify(|v| {
                    v.get_or_insert(NO_UID);
                });
            }
            self.uid().unwrap_or(NO_UID)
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
        owner: Arc<Owner>,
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
            self.owner.start();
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
                started: Once::new(),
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

        // Serialized by capture_transition. Never call into the UDP table or wait
        // for any owner while holding the publication lock (including on shutdown).
        pub(crate) async fn replace(
            &self,
            policy: Option<AppRoutingPolicy>,
        ) -> anyhow::Result<u64> {
            let policy = policy.map(Arc::new);
            let (generation, previous) = {
                let mut state = self.0.lock();
                let generation = self.1.fetch_add(1, Ordering::Release) + 1;
                state.policy = policy.clone();
                (
                    generation,
                    state.active.values().cloned().collect::<Vec<_>>(),
                )
            };
            let changes = previous.iter().map(|old| async {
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
            });
            timeout(Duration::from_secs(8), futures::future::join_all(changes))
                .await
                .map_err(|_| {
                    anyhow::anyhow!(
                        "app policy {generation} published but retirement did not finish"
                    )
                })?;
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
            for i in 0..CAPACITY {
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
            for i in 0..CAPACITY {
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
            for _ in 0..CAPACITY {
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
            .replace(Some(AppRoutingPolicy::default()))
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
        routes.replace(Some(policy.clone())).await.unwrap();
        reply.send(Some(42)).unwrap();
        let old = pending.await;
        assert!(old.decision.direct());
        let mut switch = std::pin::pin!(routes.replace(Some(AppRoutingPolicy {
            unknown_uid: Direct,
            ..Default::default()
        })));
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
}
