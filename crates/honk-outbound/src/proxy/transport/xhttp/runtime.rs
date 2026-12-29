use super::preparation::PreparationState;
use super::request::{RequestTemplate, ResolvedMode, sample};
use super::session::{RequestOwner, connect};
use super::stream::{Flow, FlowPermit, FlushBarriers, XhttpStream};
use super::upload::{
    RequestContext, Upload, UploadLane, UploadRequest, packet_upload, streaming_upload,
};
use super::{MAX_CARRIERS, MAX_REQUESTS, STREAM_WRITE, XhttpPreparation, XhttpSession};
use crate::proxy::{
    AsyncReadWrite,
    transport::{MaybeTls, maybe_tls_wrap_concrete},
};
use crate::runtime::NodeRuntime;
use crate::session::{ManagedSession, OpenError, SessionPool, SessionPoolConfig};
use bytes::Bytes;
use futures_util::FutureExt;
use honk_config::node::Node;
use parking_lot::Mutex;
use std::{future::Future, io, pin::Pin, sync::Arc, time::Duration};
use tokio::{
    net::TcpStream,
    sync::{Notify, Semaphore},
    time::Instant,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Phase {
    Running,
    Retired,
    ShuttingDown,
}

#[derive(Debug)]
pub(super) struct Lifecycle {
    pub(super) phase: Phase,
    warm_retained: bool,
}

impl Lifecycle {
    pub(super) fn is_retired(&self) -> bool {
        self.phase != Phase::Running
    }
}

type SharedTemplate = Arc<Result<RequestTemplate, crate::SharedError>>;

/// One endpoint: its dial node, carriers and request shape.
#[derive(Debug, Clone)]
pub(crate) struct Peer {
    pub(super) node: Arc<Node>,
    pub(crate) pool: Arc<SessionPool<XhttpSession>>,
    template: SharedTemplate,
}

impl Peer {
    fn new(node: Node) -> Self {
        Self {
            template: Arc::new(RequestTemplate::new(&node).map_err(crate::SharedError::new)),
            node: Arc::new(node),
            pool: Arc::new(SessionPool::new(SessionPoolConfig {
                max_sessions: MAX_CARRIERS,
                max_streams_per_session: MAX_REQUESTS,
                ..SessionPoolConfig::default()
            })),
        }
    }

    pub(super) fn template(&self) -> anyhow::Result<&RequestTemplate> {
        self.template
            .as_ref()
            .as_ref()
            .map_err(|error| anyhow::Error::new(error.clone()))
    }

    pub(super) async fn reserve(
        &self,
        runtime: &Arc<NodeRuntime>,
        tcp: Arc<Mutex<Option<TcpStream>>>,
        timeout: Duration,
    ) -> anyhow::Result<(Arc<XhttpSession>, RequestOwner)> {
        let runtime = runtime.clone();
        let node = self.node.clone();
        let admission = self
            .pool
            .dial_admission()
            .unwrap_or_else(crate::runtime::capture_dial_admission);
        admission
            .scope(self.pool.open_with(
                move || XhttpRuntime::dial(runtime, node, tcp, timeout),
                |session, permit| {
                    std::future::ready(Ok::<_, OpenError>((
                        session,
                        RequestOwner::Pool { _permit: permit },
                    )))
                },
            ))
            .await
    }
}

#[derive(Debug)]
pub(crate) struct XhttpRuntime {
    /// Upload carriers, and GET carriers too without a download peer.
    pub(crate) upload: Peer,
    download: Option<Peer>,
    // Leave room for uploads: GET-only packet flows cannot consume every request slot.
    flows: Arc<Semaphore>,
    flow_owner: Option<Arc<Self>>,
    admission: tokio::sync::Mutex<()>,
    pub(super) lifecycle: Mutex<Lifecycle>,
    pub(super) lifecycle_changed: Notify,
}

fn packet_flush_barriers(node: &Node) -> FlushBarriers {
    // Setup + first application flush; Encryption's handshake needs an extra barrier.
    // Keep that extra barrier on resumed 0-RTT to avoid depending on mutable ticket state.
    FlushBarriers {
        remaining: 2 + u8::from(node.vless().is_some_and(|vless| vless.is_encrypted())),
        settled_prefix: 0,
    }
}

impl XhttpRuntime {
    pub(crate) fn new(node: &Node) -> Option<Arc<Self>> {
        node.is_xhttp()
            .then(|| Self::with_download(node, node.xhttp_download_view()))
    }

    pub(super) fn with_download(node: &Node, download: Option<Node>) -> Arc<Self> {
        Self::with_peers(Peer::new(node.clone()), download.map(Peer::new), None)
    }

    pub(crate) fn private(self: &Arc<Self>) -> anyhow::Result<Arc<Self>> {
        anyhow::ensure!(!self.is_retired(), "XHTTP runtime retired");
        let lease = |p: &Peer| -> anyhow::Result<Peer> {
            Ok(Peer {
                pool: p.pool.private()?,
                ..p.clone()
            })
        };
        let upload = lease(&self.upload)?;
        let download = self.download.as_ref().map(lease).transpose()?;
        Ok(Self::with_peers(upload, download, Some(self.clone())))
    }

    fn with_peers(
        upload: Peer,
        download: Option<Peer>,
        flow_owner: Option<Arc<Self>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            upload,
            download,
            flows: flow_owner.as_ref().map_or_else(
                || Arc::new(Semaphore::new(MAX_REQUESTS)),
                |owner| owner.flows.clone(),
            ),
            flow_owner,
            admission: tokio::sync::Mutex::new(()),
            lifecycle: Mutex::new(Lifecycle {
                phase: Phase::Running,
                warm_retained: false,
            }),
            lifecycle_changed: Notify::new(),
        })
    }

    fn check_split_ech(&self) -> io::Result<()> {
        // A split GET can dial first; check upload capability without starting its lookup.
        if self.download.is_some()
            && self
                .upload
                .node
                .tls()
                .is_some_and(|tls| tls.ech_query_server_name.is_some())
            && !crate::bootstrap::ech_required()?
        {
            return Err(crate::tls::missing_ech_upstream());
        }
        Ok(())
    }

    fn peers(&self) -> impl Iterator<Item = &Peer> {
        std::iter::once(&self.upload).chain(self.download.as_ref())
    }

    pub(crate) fn pools(&self) -> impl Iterator<Item = &Arc<SessionPool<XhttpSession>>> {
        self.peers().map(|peer| &peer.pool)
    }

    pub(crate) fn set_dial_admission(&self, admission: crate::runtime::CapturedDialAdmission) {
        let lifecycle = self.lifecycle.lock();
        if !lifecycle.is_retired() {
            for pool in self.pools() {
                pool.set_dial_admission(admission.clone());
            }
        }
    }

    pub(crate) fn retire(&self) {
        let mut lifecycle = self.lifecycle.lock();
        if lifecycle.phase == Phase::Running {
            lifecycle.phase = Phase::Retired;
        }
        for pool in self.pools() {
            pool.clear_dial_admission();
        }
        self.lifecycle_changed.notify_waiters();
        self.finish_retirement_locked(&lifecycle);
    }

    pub(crate) fn shutdown(&self) {
        let mut lifecycle = self.lifecycle.lock();
        lifecycle.phase = Phase::ShuttingDown;
        self.lifecycle_changed.notify_waiters();
        for pool in self.pools() {
            pool.shutdown();
        }
    }

    pub(crate) fn set_warm_retained(&self, retained: bool) {
        let mut lifecycle = self.lifecycle.lock();
        lifecycle.warm_retained = retained;
        if retained || self.flows.available_permits() == MAX_REQUESTS {
            for pool in self.pools() {
                pool.set_warm_retained(retained);
            }
        }
    }

    pub(super) fn is_retired(&self) -> bool {
        self.lifecycle.lock().is_retired()
    }

    pub(super) fn finish_retirement(&self) {
        self.finish_retirement_locked(&self.lifecycle.lock());
    }

    fn finish_retirement_locked(&self, lifecycle: &Lifecycle) {
        if self.flows.available_permits() != MAX_REQUESTS {
            return;
        }
        for pool in self.pools() {
            if lifecycle.is_retired() {
                pool.retire();
            } else {
                pool.set_warm_retained(lifecycle.warm_retained);
            }
        }
    }

    pub(super) fn dial(
        runtime: Arc<NodeRuntime>,
        node: Arc<Node>,
        tcp: Arc<Mutex<Option<TcpStream>>>,
        timeout: Duration,
    ) -> Pin<Box<impl Future<Output = anyhow::Result<Arc<XhttpSession>>> + Send>> {
        // TLS/ECH setup otherwise copies a large future through each generic pool frame.
        Box::pin(async move {
            let quality = runtime.transport_quality();
            let scope = crate::runtime::capture_dial_scope().physical_setup();
            let feedback = scope.clone();
            let deadline = Instant::now() + timeout * 3;
            let setup = scope.scope(quality.scope(async move {
                let permit = runtime.acquire_carrier_permit()?;
                let tcp = tcp.lock().take();
                let tls = maybe_tls_wrap_concrete(&node, tcp, timeout).await?;
                let peer = match &tls {
                    MaybeTls::Plain(tcp) => tcp.peer_addr(),
                    MaybeTls::Tls(tls) => tls.get_ref().get_ref().peer_addr(),
                };
                let stream = tls.boxed();
                let stream: Box<dyn AsyncReadWrite> = match permit {
                    Some(permit) => Box::new(crate::proxy::RuntimeOwnedIo {
                        inner: stream,
                        _owner: permit,
                    }),
                    None => stream,
                };
                connect(stream, peer).await
            }));
            tokio::pin!(setup);
            tokio::select! {
                biased;
                result = &mut setup => result,
                _ = tokio::time::sleep_until(deadline) => {
                    // Snapshot before dropping setup removes its physical-admission waiter.
                    if feedback.is_waiting_for_admission() {
                        Err(anyhow::Error::new(crate::proxy::PacketRejection::Capacity))
                    } else {
                        Err(io::Error::new(io::ErrorKind::TimedOut, "XHTTP carrier setup timeout").into())
                    }
                }
            }
        })
    }

    pub(crate) async fn warm(runtime: &Arc<NodeRuntime>, timeout: Duration) -> anyhow::Result<()> {
        let transport = runtime
            .xhttp
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("no XHTTP runtime"))?;
        anyhow::ensure!(!transport.is_retired(), "XHTTP runtime retired");
        transport.check_split_ech()?;
        for peer in transport.peers() {
            let dial_runtime = runtime.clone();
            let node = peer.node.clone();
            runtime
                .scope_tasks(crate::runtime::flow_observation::without(
                    peer.pool
                        .offer(move || {
                            Self::dial(dial_runtime, node, Arc::new(Mutex::new(None)), timeout)
                        })
                        .boxed(),
                ))
                .await?;
        }
        Ok(())
    }

    pub(super) async fn retired(&self) {
        loop {
            let changed = self.lifecycle_changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if self.is_retired() {
                return;
            }
            changed.await;
        }
    }

    pub(crate) async fn prepare(
        self: &Arc<Self>,
        runtime: &Arc<NodeRuntime>,
        tcp: Option<TcpStream>,
        timeout: Duration,
    ) -> anyhow::Result<(Box<dyn AsyncReadWrite>, XhttpPreparation)> {
        self.check_split_ech()?;
        let state = PreparationState::new(self.clone(), self.upload.clone());
        let download = self
            .download
            .as_ref()
            .map(|download| PreparationState::new(self.clone(), download.clone()));
        let mut preparation = XhttpPreparation::new(
            self.clone(),
            download.iter().cloned().chain([state.clone()]).collect(),
        );
        let stream = runtime
            .scope_tasks(
                async {
                    tokio::select! {
                        result = self.open_inner(runtime, tcp, timeout, state, download) => result,
                        _ = self.retired() => anyhow::bail!("XHTTP runtime retired"),
                    }
                }
                .boxed(),
            )
            .await?;
        preparation.flow = Some(stream.flow.clone());
        Ok((stream, preparation))
    }

    pub(super) async fn open_inner(
        self: &Arc<Self>,
        runtime: &Arc<NodeRuntime>,
        tcp: Option<TcpStream>,
        timeout: Duration,
        preparation: Arc<PreparationState>,
        download_preparation: Option<Arc<PreparationState>>,
    ) -> anyhow::Result<Box<XhttpStream>> {
        // GET plus its reserved upload lane are one logical admission unit.
        let admission_guard = self.admission.lock().await;
        anyhow::ensure!(!self.is_retired(), "XHTTP runtime retired");
        let flow_permit = self
            .flows
            .clone()
            .try_acquire_owned()
            .map_err(|_| anyhow::Error::new(crate::proxy::PacketRejection::Capacity))?;
        let flow_permit = FlowPermit {
            permit: Some(flow_permit),
            transport: self.flow_owner.as_ref().unwrap_or(self).clone(),
        };
        let template = self.upload.template()?;
        let session = match template.mode {
            ResolvedMode::StreamOne => String::new(),
            ResolvedMode::PacketUp | ResolvedMode::StreamUp => uuid::Uuid::new_v4().to_string(),
        };
        let tcp = Arc::new(Mutex::new(tcp));
        let context = RequestContext {
            runtime,
            tcp: tcp.clone(),
            timeout,
            preparation: &preparation,
        };
        // The GET template and carriers come from one peer. A supplied socket reaches the upload
        // endpoint, so the download peer dials its own.
        let (get_preparation, get_tcp) = match &download_preparation {
            Some(download) => (download, Arc::new(Mutex::new(None))),
            None => (&preparation, tcp.clone()),
        };
        let get = get_preparation.peer.template()?;
        let get_context = RequestContext {
            runtime,
            tcp: get_tcp,
            timeout,
            preparation: get_preparation,
        };
        let streaming_post = async || {
            context
                .request_with_retry(template.request(&session, None, true, None)?, false, None)
                .await
        };
        let (download, upload) = match template.mode {
            ResolvedMode::StreamOne => Upload::stream_one(streaming_post().await?),
            ResolvedMode::StreamUp | ResolvedMode::PacketUp => {
                let download = get_context
                    .request_with_retry(get.request(&session, None, false, None)?, true, None)
                    .await?;
                let download = Upload::download(download);
                preparation.bind_download();
                let upload = if template.mode == ResolvedMode::PacketUp {
                    // Reserve alongside GET so one-request peers cannot strand the upload.
                    let (session, permit) =
                        preparation.reserve(runtime, tcp.clone(), timeout).await?;
                    Upload::Packet(UploadLane::new(session, permit))
                } else {
                    Upload::Streaming(UploadRequest::from_request(streaming_post().await?))
                };
                (download, upload)
            }
        };
        anyhow::ensure!(!self.is_retired(), "XHTTP runtime retired");
        let carrier = match &upload {
            Upload::Streaming(request) => &request.session,
            Upload::Packet(lane) => &lane.session,
        };
        preparation.select_upload(carrier);
        drop(admission_guard);
        let limit = match template.mode {
            ResolvedMode::PacketUp => sample(template.post_bytes) as usize,
            ResolvedMode::StreamUp | ResolvedMode::StreamOne => STREAM_WRITE,
        };
        let flow = Flow::new(limit);
        let driver_flow = flow.clone();
        let runtime_owner = runtime.clone();
        // Unpublished runtimes have no pool-bound owner to supply replacement admission.
        let admission = crate::runtime::capture_dial_admission();
        let download_session = download.session.clone();
        let driver = crate::runtime::spawn_owned(admission.scope(async move {
            let upload = async {
                match upload {
                    Upload::Streaming(upload) => {
                        streaming_upload(upload, driver_flow.clone()).await
                    }
                    Upload::Packet(lane) => {
                        packet_upload(
                            runtime_owner,
                            tcp,
                            timeout,
                            session,
                            driver_flow.clone(),
                            lane,
                            preparation,
                        )
                        .await
                    }
                }
            };
            let result = tokio::select! {
                result = upload => result,
                // Clean GOAWAY preserves buffered GET EOF and other upload carriers.
                // Explicit shutdown still publishes Closed and wakes this observer.
                _ = download_session.wait_until(XhttpSession::is_failed_terminal) => Err(download_session.stopped()),
            };
            if let Err(error) = result {
                driver_flow.fail(error);
            }
        }))
        .ok_or(crate::proxy::PacketRejection::Cancelled)?;
        Ok(Box::new(XhttpStream {
            download,
            flow,
            packet_flush_barriers: (template.mode == ResolvedMode::PacketUp)
                .then(|| packet_flush_barriers(&runtime.node)),
            driver,
            _runtime: runtime.clone(),
            _flow_permit: flow_permit,
            read_result: None,
            payload: Bytes::new(),
        }))
    }
}

impl Drop for XhttpRuntime {
    fn drop(&mut self) {
        for pool in self.pools() {
            pool.shutdown();
        }
    }
}
