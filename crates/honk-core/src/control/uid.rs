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
    #[cfg(feature = "native-api")]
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
            #[cfg(feature = "native-api")]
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
                    #[cfg(feature = "native-api")]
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

#[cfg(all(test, feature = "native-api"))]
mod tests {
    use super::*;
    use crate::control::{
        EndpointReservation, UdpEndpointPool,
        tests::{
            store_active_tcp_flow,
            support::{TestRetirement, UdpTestReplySocketFactory, control_plane},
        },
    };
    use crate::native_api::{NativeServer, NativeState};
    use serde_json::{Value, json};
    use std::sync::mpsc;
    use std::time::{Duration, Instant, SystemTime};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream, UdpSocket},
        time::timeout,
    };

    const WAIT: Duration = Duration::from_secs(5);
    type Call = (u8, SocketAddr, SocketAddr, mpsc::Sender<Option<u32>>);

    fn gated_resolver() -> (UidResolver, tokio::sync::mpsc::UnboundedReceiver<Call>) {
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
    async fn uid_enrichment_updates_matching_tcp_udp_flow_without_blocking_admission()
    -> anyhow::Result<()> {
        timeout(Duration::from_secs(15), async {
            for enabled in [false, true] {
                let api = TcpListener::bind("127.0.0.1:0").await?;
                let listen = api.local_addr()?;
                let mut config = honk_config::Config::default();
                config.ensure_builtin_nodes();
                config.global.nfqueue_enable = false;
                config.global.store_subscribe = false;
                config.global.dial_mode = "ip".into();
                config.experimental.native_api.enabled = true;
                config.experimental.native_api.listen = listen.to_string();
                config.experimental.native_api.allow_anonymous_loopback = true;
                let mut plane = control_plane(config);
                plane.udp_pool = Arc::new(UdpEndpointPool::with_reply_socket_factory(
                    2,
                    Arc::new(UdpTestReplySocketFactory),
                ));
                assert!(plane.uid_worker.is_none());
                let (resolver, mut calls) = gated_resolver();
                plane.set_uid_resolver(enabled.then_some(resolver));
                let state =
                    NativeState::new(&mut plane, listen, SystemTime::now(), Instant::now()).await?;
                state.observation.attach_for_test();
                let server = NativeServer::start(api, Arc::new(state));
                let http = reqwest::Client::builder().no_proxy().build()?;
                let get = async |path: &str| -> anyhow::Result<Value> {
                    Ok(http
                        .get(format!("http://{listen}/api/v1/{path}"))
                        .send()
                        .await?
                        .error_for_status()?
                        .json()
                        .await?)
                };
                let handle = plane.spawn_handle();
                assert_eq!(handle.uid.is_some(), enabled);
                let retirement = TestRetirement::start(&handle);
                let listener = TcpListener::bind("127.0.0.1:0").await?;
                let tcp_dst = listener.local_addr()?;
                let mut client = TcpStream::connect(tcp_dst).await?;
                let (accepted, tcp_src) = listener.accept().await?;
                store_active_tcp_flow(&handle, tcp_dst, tcp_src).await?;
                let tcp = handle.clone();
                let relay =
                    tokio::spawn(async move { tcp.serve_connection(accepted, tcp_src).await });
                let (mut upstream, _) = listener.accept().await?;
                let held = if enabled {
                    let (proto, src, dst, reply) = calls.recv().await.unwrap();
                    assert_eq!((proto, src, dst), (6, tcp_src, tcp_dst));
                    Some(reply)
                } else {
                    None
                };
                client.write_all(b"t").await?;
                assert_eq!(upstream.read_u8().await?, b't');

                let client_udp = UdpSocket::bind("127.0.0.1:0").await?;
                let upstream_udp = UdpSocket::bind("127.0.0.1:0").await?;
                let (udp_src, udp_dst) = (client_udp.local_addr()?, upstream_udp.local_addr()?);
                let EndpointReservation::Initializing(lease) = handle.udp_pool.reserve_or_enqueue(
                    honk_datapath::ScopeId::HOST,
                    udp_src,
                    udp_dst,
                    b"u",
                    Arc::new(tokio::sync::Semaphore::new(1)).try_acquire_owned()?,
                    &handle.stats,
                ) else {
                    panic!("new UDP tuple must initialize");
                };
                handle.serve_udp_connection(lease).await?;
                let mut bytes = [0];
                assert_eq!(upstream_udp.recv(&mut bytes).await?, 1);
                assert_eq!(bytes, *b"u");

                let initial = get("connections?detail=full").await?;
                let [tcp_flow, udp_flow] = ["tcp", "udp"].map(|network| {
                    let entry = &initial[network][0];
                    assert_eq!(entry.get("owner_uid"), Some(&Value::Null));
                    entry["flow_id"].as_str().unwrap()
                });
                let paths = [tcp_flow, udp_flow].map(|id| format!("flows/{id}"));
                for path in &paths {
                    assert_eq!(get(path).await?["input"].get("uid"), Some(&Value::Null));
                }
                if let Some(reply) = held {
                    reply.send(Some(0)).unwrap();
                    let (proto, src, dst, reply) = calls.recv().await.unwrap();
                    assert_eq!((proto, src, dst), (17, udp_src, udp_dst));
                    reply.send(Some(u32::MAX - 1)).unwrap();
                    while get(&paths[1]).await?["input"]["uid"].is_null() {
                        tokio::task::yield_now().await;
                    }
                }
                let connections = get("connections").await?;
                let flows = get("flows?detail=full").await?;
                for (network, flow_id, path, uid) in [
                    ("tcp", tcp_flow, &paths[0], 0),
                    ("udp", udp_flow, &paths[1], u32::MAX - 1),
                ] {
                    let expected = json!(enabled.then_some(uid));
                    assert_eq!(connections[network][0]["owner_uid"], expected);
                    assert_eq!(get(path).await?["input"]["uid"], expected);
                    let row = flows["flows"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .find(|row| row["id"] == flow_id)
                        .unwrap();
                    assert_eq!(row["input"]["uid"], expected);
                }
                client.shutdown().await?;
                upstream.shutdown().await?;
                relay.await??;
                retirement.join(&handle).await?;
                server.shutdown().await;
                plane.finalize_userspace_shutdown().await?;
                assert!(plane.uid_worker.is_none() && calls.recv().await.is_none());
            }
            Ok(())
        })
        .await?
    }

    #[tokio::test]
    async fn full_queue_and_late_results_never_relabel_a_reused_tuple() -> anyhow::Result<()> {
        use crate::connection_tracker::ConnectionEntry;
        use crate::native_api::events::EventHub;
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
                Arc::new(EventHub::new(instance)),
            ));
            let src = "127.0.0.1:31000".parse()?;
            let dst = "127.0.0.1:443".parse()?;
            let register = || {
                let flow = Arc::new(store.begin(Network::Tcp, src, dst).unwrap());
                let id = tracker.register(ConnectionEntry {
                    id: Uuid::new_v4(),
                    source: src,
                    destination: dst,
                    owner_uid: NO_UID.into(),
                    native_flow_id: Some(flow.id().into()),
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
                    store.get(flow.id()).unwrap()["input"].get("uid"),
                    Some(&Value::Null)
                );
            }
            assert_eq!(
                store.get(old.id()).unwrap()["input"].get("uid"),
                Some(&Value::Null)
            );
            assert_eq!(
                rows.iter()
                    .find(|entry| entry.id == good_id.to_string())
                    .unwrap()
                    .owner_uid,
                Some(7)
            );
            assert_eq!(store.get(good.id()).unwrap()["input"]["uid"], 0);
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
