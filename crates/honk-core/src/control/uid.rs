//! Optional blocking UID attribution, once per admitted connection, never per packet.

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

struct Lookup {
    conn_id: Option<Uuid>,
    flow: Option<(Uuid, std::sync::Weak<crate::observe::flows::FlowStore>)>,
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
        let mut queue = self.0.state.lock();
        if queue.closed {
            return;
        }
        if queue.items.len() >= CAPACITY {
            drop(queue);
            if self.0.dropped.fetch_add(1, Ordering::Relaxed) == 0 {
                tracing::debug!(
                    capacity = CAPACITY,
                    "connection UID lookup queue full; dropping attribution"
                );
            }
            return;
        }
        queue.items.push_back(Lookup {
            conn_id,
            flow: flow.map(|flow| flow.uid_target()),
            proto,
            src,
            dst,
        });
        self.0.wake.notify_one();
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
                    let Some(uid) =
                        resolver(job.proto, job.src, job.dst).filter(|uid| *uid != NO_UID)
                    else {
                        continue;
                    };
                    if let Some(id) = job.conn_id {
                        tracker.update_owner_uid(&id, uid);
                    }
                    if let Some((id, store)) = job.flow
                        && let Some(store) = store.upgrade()
                    {
                        store.set_uid(&id, uid);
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
}
