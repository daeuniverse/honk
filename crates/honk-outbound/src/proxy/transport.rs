//! Shared stream-transport helpers for proxy handlers.
//!
//! Trojan, VMess and VLESS all wrap their connections in the same order:
//!
//! ```text
//! TCP -> (TLS/REALITY) -> (WebSocket | gRPC | XHTTP) -> protocol header
//! ```
//!
//! This module provides the reusable pieces so each handler only implements
//! its own protocol handshake:
//!
//! - [`wrap_transport`]: cold or supplied TCP/TLS wrapping, including one-shot XHTTP,
//! - [`wrap_transport_runtime`]: XHTTP physical reuse owned by the node generation,
//! - [`maybe_tls_wrap`]: just the TCP/TLS step, preserving the same setup budget.
//! - [`wrap_tunnel`]: TLS and transport over a stream tunneled through earlier hops.
//! - [`grpc`]: gRPC gun framing over a connection-owned HTTP/2 client.
//! - [`xhttp`]: raw XHTTP bodies over bounded node-owned HTTP/2 carriers.

use std::borrow::Cow;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};

use bytes::{Buf, Bytes};
use futures_util::{SinkExt, StreamExt};
use honk_config::node::Node;
use percent_encoding::{AsciiSet, CONTROLS, PercentEncode, utf8_percent_encode};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};

use crate::proxy::transport::grpc::wrap_grpc;

use super::AsyncReadWrite;
use crate::transport_quality::tcp::ObservedTcp;

pub(crate) struct TransportPreparation(Option<xhttp::XhttpPreparation>);

impl TransportPreparation {
    pub(crate) fn none() -> Self {
        Self(None)
    }

    pub(crate) fn commit(self) -> anyhow::Result<()> {
        self.0.map_or(Ok(()), xhttp::XhttpPreparation::commit)
    }
}

pub(crate) async fn write_request<W: tokio::io::AsyncWrite + Unpin + ?Sized>(
    stream: &mut W,
    request: &[u8],
) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;
    stream.write_all(request).await?;
    stream.flush().await?;
    crate::runtime::flow_observation::milestone(
        crate::runtime::flow_observation::Milestone::TargetRequestSent,
    );
    Ok(())
}

/// Connect if needed, then apply TLS and `node.transport` wrapping.
pub(crate) async fn wrap_transport(
    node: &Node,
    tcp: Option<TcpStream>,
    connect_timeout: std::time::Duration,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    if node.is_xhttp() {
        let owner = crate::runtime::NodeRuntime::try_ephemeral_guarded(node)?;
        let runtime = owner.runtime();
        let stream = wrap_transport_runtime(&runtime, tcp, connect_timeout).await?;
        return Ok(Box::new(crate::proxy::RuntimeOwnedIo {
            inner: stream,
            _owner: owner,
        }));
    }
    let stream = maybe_tls_wrap(node, tcp, connect_timeout).await?;
    wrap_after_tls(node, stream).await
}

/// Reuse the node-owned physical H2 pool, not a pool of logical protocol streams.
pub(crate) async fn wrap_transport_runtime(
    runtime: &std::sync::Arc<crate::runtime::NodeRuntime>,
    tcp: Option<TcpStream>,
    connect_timeout: std::time::Duration,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    let (stream, preparation) = prepare_transport_runtime(runtime, tcp, connect_timeout).await?;
    preparation.commit()?;
    Ok(stream)
}

pub(super) async fn prepare_transport(
    node: &Node,
    runtime: Option<&Arc<crate::runtime::NodeRuntime>>,
    tcp: Option<TcpStream>,
    timeout: std::time::Duration,
) -> anyhow::Result<(Box<dyn AsyncReadWrite>, TransportPreparation)> {
    match runtime {
        Some(runtime) => prepare_transport_runtime(runtime, tcp, timeout).await,
        None => Ok((
            wrap_transport(node, tcp, timeout).await?,
            TransportPreparation::none(),
        )),
    }
}

/// Caller-owned preparation: unpublished XHTTP carriers roll back unless the
/// selected UDP candidate commits them through its existing preparation fence.
pub(crate) async fn prepare_transport_runtime(
    runtime: &std::sync::Arc<crate::runtime::NodeRuntime>,
    tcp: Option<TcpStream>,
    connect_timeout: std::time::Duration,
) -> anyhow::Result<(Box<dyn AsyncReadWrite>, TransportPreparation)> {
    if let Some(xhttp) = &runtime.xhttp {
        let (stream, preparation) = xhttp.prepare(runtime, tcp, connect_timeout).await?;
        return Ok((stream, TransportPreparation(Some(preparation))));
    }
    let stream = maybe_tls_wrap(&runtime.node, tcp, connect_timeout).await?;
    Ok((
        wrap_after_tls(&runtime.node, stream).await?,
        TransportPreparation::none(),
    ))
}

pub(crate) async fn wrap_after_tls(
    node: &Node,
    stream: Box<dyn AsyncReadWrite>,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    match node.transport().unwrap().transport.as_str() {
        "" | "tcp" => Ok(stream), // raw TCP/TLS
        "ws" => relay_upload::wrap_node_ws(node, stream).await,
        "grpc" => wrap_grpc(node, stream).await,
        // Unknown transport must not silently degrade to raw TCP — a
        // mistyped transport means a different protocol than intended.
        other => anyhow::bail!(
            "node '{}': unsupported transport '{}' (expected tcp/ws/grpc; xhttp requires its runtime)",
            node.name,
            other
        ),
    }
}

/// Connect if needed and apply TLS or authenticated REALITY. `None` identifies
/// a cold dial whose admission may be reused after dropping its failed socket;
/// a supplied socket always needs fresh admission for a replacement.
pub(crate) async fn maybe_tls_wrap(
    node: &Node,
    tcp: Option<TcpStream>,
    connect_timeout: std::time::Duration,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    Ok(maybe_tls_wrap_concrete(node, tcp, connect_timeout)
        .await?
        .boxed())
}

/// [`maybe_tls_wrap`] without erasing the concrete stream type: the XTLS
/// Vision direct-copy switch must reach the raw TCP socket under the TLS
/// stream once the server abandons the outer TLS session.
pub(crate) enum MaybeTls {
    Tls(crate::tls::TlsStream<ObservedTcp>),
    Plain(Box<ObservedTcp>),
}
impl MaybeTls {
    fn boxed(self) -> Box<dyn AsyncReadWrite> {
        match self {
            Self::Tls(stream) => Box::new(crate::tls::BatchRead::relay(stream)),
            Self::Plain(stream) => stream,
        }
    }
}

/// Run the protocol validator when the node sets a TLS ALPN or WebSocket
/// headers, for both the physical and the tunneled TLS path.
fn validate_stream_options(node: &Node) -> anyhow::Result<()> {
    if node.tls().is_some_and(|tls| !tls.alpn.is_empty())
        || node
            .transport()
            .is_some_and(|transport| !transport.ws_headers.is_empty())
    {
        node.validate_protocol()?;
    }
    Ok(())
}

pub(crate) async fn maybe_tls_wrap_concrete(
    node: &Node,
    tcp: Option<TcpStream>,
    connect_timeout: std::time::Duration,
) -> anyhow::Result<MaybeTls> {
    let tls = node.tls().unwrap();
    validate_stream_options(node)?;
    let reality = crate::reality::parse_reality_config(node)?;
    let uses_tls = reality.is_some() || tls.enabled;
    let cold = tcp.is_none();
    let initial_tcp = async {
        let (tcp, commit) = match tcp {
            Some(tcp) => (tcp, None),
            None => {
                let addr = format!("{}:{}", node.host(), node.port);
                if uses_tls {
                    crate::util::connect_proxy_tls(&addr, connect_timeout).await?
                } else {
                    (
                        crate::util::connect_proxy(&addr, connect_timeout).await?,
                        None,
                    )
                }
            }
        };
        if (!cold || node.is_xhttp())
            && let Some(observer) = crate::runtime::flow_observation::current()
        {
            observer.attached(tcp.peer_addr().ok());
        }
        Ok::<_, std::io::Error>((tcp, commit))
    };
    if let Some(reality) = reality {
        let deadline = tokio::time::Instant::now() + connect_timeout.saturating_mul(3);
        let alpn = node.is_xhttp().then_some(b"\x02h2".as_slice());
        let mut commit = None;
        let setup = async {
            let (tcp, health_commit) = initial_tcp.await?;
            commit = health_commit;
            let peer = tcp.peer_addr()?;
            let tcp = ObservedTcp::new(tcp);
            let chrome = crate::tls::chrome_mode();
            let mut tls_stream = match crate::reality::reality_connect_with_key_shares(
                crate::tls::RecordReads::for_node(node).wrap(tcp),
                &reality,
                chrome,
                true,
                alpn,
            )
            .await
            {
                Ok(stream) => stream,
                Err(error) if error.is::<crate::reality::RealityMaskCertificate>() => {
                    // The failed handshake has dropped its SSL/TCP before admission
                    // transfers. Supplied sockets cannot spend another dial's credit.
                    let replacement = async {
                        let remaining =
                            deadline.saturating_duration_since(tokio::time::Instant::now());
                        if remaining.is_zero() {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "REALITY setup timeout",
                            )
                            .into());
                        }
                        let tcp =
                            crate::util::connect_proxy_addr(peer, connect_timeout.min(remaining))
                                .await?;
                        let tcp = ObservedTcp::new(tcp);
                        crate::reality::reality_connect_with_key_shares(
                            crate::tls::RecordReads::for_node(node).wrap(tcp),
                            &reality,
                            chrome,
                            false,
                            alpn,
                        )
                        .await
                    };
                    crate::runtime::admit_replacement_dial(replacement, cold).await?
                }
                Err(error) => return Err(error),
            };
            // Xray REALITY omits server ALPN; XHTTP selects H2 after authentication.
            tls_stream.get_mut().get_mut().activate();
            crate::runtime::flow_observation::milestone(
                crate::runtime::flow_observation::Milestone::TransportReady,
            );
            Ok(MaybeTls::Tls(tls_stream))
        };
        let result = tokio::time::timeout_at(deadline, setup)
            .await
            .map_err(|_| {
                anyhow::Error::new(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "REALITY setup timeout",
                ))
            })
            .and_then(|inner| inner);
        match &result {
            Ok(_) => {
                if let Some(commit) = commit {
                    commit.record_success();
                }
            }
            Err(error) => {
                if let Some(commit) = commit
                    && !crate::fault::is_local_refusal(error.as_ref())
                {
                    commit.record_failure();
                }
            }
        }
        return result;
    }
    let (tcp, commit) = initial_tcp.await?;
    let mut tcp = ObservedTcp::new(tcp);
    if tls.enabled {
        let connector = crate::tls::build_connector(node)?;
        let server_name = node.tls_server_name();
        // Bound standard TLS handshake by `connect_timeout` (matching AnyTLS) so
        // silent peers time out and demote inside outer dial/probe/carrier budgets.
        let tls_timeout = connect_timeout;
        let mut tls_stream =
            match tokio::time::timeout(tls_timeout, connector.connect(&server_name, tcp)).await {
                Ok(Ok(stream)) => stream,
                Ok(Err(error)) => {
                    if let Some(commit) = commit
                        && !crate::fault::is_local_refusal(error.as_ref())
                    {
                        commit.record_failure();
                    }
                    return Err(error);
                }
                Err(_) => {
                    if let Some(commit) = commit {
                        commit.record_failure();
                    }
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "TLS handshake timeout",
                    )
                    .into());
                }
            };
        if node.is_xhttp() && tls_stream.ssl().selected_alpn_protocol() != Some(b"h2") {
            if let Some(commit) = commit {
                commit.record_failure();
            }
            anyhow::bail!("XHTTP requires negotiated h2 ALPN");
        }
        if let Some(commit) = commit {
            commit.record_success();
        }
        tls_stream.get_mut().get_mut().activate();
        crate::runtime::flow_observation::milestone(
            crate::runtime::flow_observation::Milestone::TransportReady,
        );
        return Ok(MaybeTls::Tls(tls_stream));
    }
    tcp.activate();
    crate::runtime::flow_observation::milestone(
        crate::runtime::flow_observation::Milestone::TransportReady,
    );
    Ok(MaybeTls::Plain(Box::new(tcp)))
}

/// Apply TLS or REALITY and `node.transport` over `carrier`, a stream already
/// connected to this node's server through earlier hops. Nothing here
/// connects, resolves or retries: a REALITY mask certificate stays the
/// returned error for the caller to redial with `reality_key_shares` disabled.
pub(crate) async fn wrap_tunnel(
    node: &Node,
    carrier: Box<dyn AsyncReadWrite>,
    options: crate::proxy::TunnelDialOptions,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    // XHTTP needs a node-owned pool of physical H2 carriers.
    if node.is_xhttp() {
        return Err(crate::proxy::TunnelUnsupported("xhttp").into());
    }
    let (Some(tls), Some(transport)) = (node.tls(), node.transport()) else {
        return Err(crate::proxy::TunnelUnsupported(node.protocol().as_str()).into());
    };
    validate_stream_options(node)?;
    let stream: Box<dyn AsyncReadWrite> =
        if let Some(reality) = crate::reality::parse_reality_config(node)? {
            let handshake = crate::reality::reality_connect_with_key_shares(
                crate::tls::RecordReads::for_node(node).wrap(carrier),
                &reality,
                crate::tls::chrome_mode(),
                options.reality_key_shares,
                None,
            );
            let tls_stream = tokio::time::timeout(options.connect_timeout * 3, handshake)
                .await
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "REALITY setup timeout")
                })??;
            Box::new(crate::tls::BatchRead::relay(tls_stream))
        } else if tls.enabled {
            let connector = crate::tls::build_connector(node)?;
            let server_name = node.tls_server_name();
            // Discovery would send this hop's server name to the local
            // resolver, outside the tunnel.
            if connector.discovers_ech(&server_name) {
                return Err(crate::proxy::TunnelUnsupported("tls ech discovery").into());
            }
            let tls_stream = connector.connect(&server_name, carrier).await?;
            Box::new(crate::tls::BatchRead::relay(tls_stream))
        } else {
            carrier
        };
    if transport.transport == "ws" {
        return wrap_ws(node, stream, true).await;
    }
    wrap_after_tls(node, stream).await
}

fn bracket_ipv6_host(host: &str) -> Cow<'_, str> {
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]").into()
    } else {
        host.into()
    }
}

fn encode_uri_path(path: &str) -> PercentEncode<'_> {
    // Paths may already contain escapes and query delimiters; preserve both.
    const ENCODE_SET: &AsciiSet = &CONTROLS
        .add(b' ')
        .add(b'"')
        .add(b'<')
        .add(b'>')
        .add(b'`')
        .add(b'{')
        .add(b'}')
        .add(b'|')
        .add(b'\\')
        .add(b'^');
    utf8_percent_encode(path, ENCODE_SET)
}

// Only the physical VMess upgrade instantiates the wire witness. Other WS
// bridges carry a unit completion and drive their original socket directly.
trait WsCarrier:
    tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + std::fmt::Debug + 'static
{
    type End: Copy + Default + Send + Unpin + std::fmt::Debug + 'static;
    const TRACK_PEER_END: bool = false;

    fn finish_upgrade(&mut self) {}
    fn completion(&self, _clean: bool, _forwarded: u64, _rejected: bool) -> Self::End {
        Self::End::default()
    }
    fn shutdown_result(_end: Self::End) -> io::Result<()> {
        Ok(())
    }
    fn omission(_end: Self::End, _pipe: &relay_upload::Writer) -> Option<io::Error> {
        None
    }
    fn restore_reset(error: io::Error) -> io::Error {
        error
    }
}

impl<S: AsyncReadWrite + ?Sized + 'static> WsCarrier for Box<S> {
    type End = ();
}

/// Upgrade an already-connected (optionally TLS-wrapped) stream to
/// WebSocket, then bridge through a duplex so the caller gets a
/// plain `AsyncRead + AsyncWrite` handle.
async fn wrap_ws<S: WsCarrier>(
    node: &Node,
    stream: S,
    retain_carrier_failure: bool,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    let transport = node.transport().unwrap();
    let ws_path = transport.ws_path.as_deref().unwrap_or("/");
    let slash = if ws_path.starts_with('/') { "" } else { "/" };
    let host = bracket_ipv6_host(node.host());

    // IntoClientRequest supplies the required tungstenite handshake headers.
    let path = encode_uri_path(ws_path);
    let uri = format!("ws://{host}:{}{slash}{path}", node.port);
    let mut request = uri
        .into_client_request()
        .map_err(|e| anyhow::anyhow!("WebSocket request build failed: {}", e))?;
    let ws_host = transport
        .ws_host
        .as_deref()
        .filter(|name| !name.is_empty())
        .map_or(host, bracket_ipv6_host);
    request.headers_mut().insert(
        tokio_tungstenite::tungstenite::http::header::HOST,
        ws_host
            .parse()
            .map_err(|e| anyhow::anyhow!("invalid WebSocket host header: {}", e))?,
    );
    for (name, value) in &transport.ws_headers {
        request.headers_mut().insert(
            name.parse::<tokio_tungstenite::tungstenite::http::HeaderName>()
                .map_err(|e| anyhow::anyhow!("invalid WebSocket header name: {}", e))?,
            value
                .parse::<tokio_tungstenite::tungstenite::http::HeaderValue>()
                .map_err(|e| anyhow::anyhow!("invalid WebSocket header value: {}", e))?,
        );
    }

    let (mut ws_stream, _response) = tokio_tungstenite::client_async(request, stream)
        .await
        .map_err(|error| anyhow::Error::new(error).context("WebSocket upgrade failed"))?;
    ws_stream.get_mut().finish_upgrade();

    Ok(Box::new(ObservedWs::bridge(
        ws_stream,
        retain_carrier_failure,
    )?))
}

#[derive(Clone)]
struct RelayWork(Arc<parking_lot::Mutex<Option<futures_util::future::BoxFuture<'static, ()>>>>);

impl RelayWork {
    fn poll(&self, cx: &mut Context<'_>) -> Poll<()> {
        match &mut *self.0.lock() {
            Some(relay) => relay.as_mut().poll(cx),
            None => Poll::Ready(()),
        }
    }
}

impl Drop for RelayWork {
    fn drop(&mut self) {
        // Either owner can retire first. Finish destruction under the same lock
        // so the other cannot return while a nested bridge still owns its writer.
        *self.0.lock() = None;
    }
}

pub(super) struct RelayTask {
    _work: RelayWork,
    task: tokio::task::AbortHandle,
}

impl std::fmt::Debug for RelayTask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(&self.task, f)
    }
}

impl RelayTask {
    pub(super) fn spawn(relay: impl Future<Output = ()> + Send + 'static) -> anyhow::Result<Self> {
        let work = RelayWork(Arc::new(parking_lot::Mutex::new(Some(Box::pin(relay)))));
        let worker = work.clone();
        let task = crate::runtime::spawn_owned(std::future::poll_fn(move |cx| worker.poll(cx)))
            .ok_or(crate::proxy::PacketRejection::Cancelled)?;
        Ok(Self { _work: work, task })
    }
}

impl Drop for RelayTask {
    fn drop(&mut self) {
        // A queued Tokio abort cannot prevent a nested transport resuming first.
        // Dispose of the lower carrier and any pending send between polls.
        self.task.abort();
    }
}

#[derive(Debug)]
pub(super) enum UploadEnd<T = ()> {
    Waiting(tokio::sync::oneshot::Receiver<io::Result<T>>),
    Finished(Result<T, Arc<io::Error>>),
}

impl<T: Copy> UploadEnd<T> {
    pub(super) fn channel() -> (tokio::sync::oneshot::Sender<io::Result<T>>, Self) {
        let (tx, rx) = tokio::sync::oneshot::channel();
        (tx, Self::Waiting(rx))
    }

    pub(super) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<T>> {
        if let Self::Waiting(rx) = self {
            let result = std::task::ready!(Pin::new(rx).poll(cx))
                .unwrap_or_else(|_| Err(io::ErrorKind::BrokenPipe.into()));
            *self = Self::Finished(result.map_err(Arc::new));
        }
        match self {
            Self::Finished(Err(error)) => Poll::Ready(Err(match error.raw_os_error() {
                Some(code) => io::Error::from_raw_os_error(code),
                None => io::Error::new(error.kind(), error.clone()),
            })),
            Self::Finished(Ok(end)) => Poll::Ready(Ok(*end)),
            Self::Waiting(_) => unreachable!(),
        }
    }
}

type WsRelayResult = Arc<OnceLock<WsRelayFailure>>;

#[derive(Debug)]
struct WsRelayFailure {
    kind: io::ErrorKind,
    cause: crate::SharedError,
    buffered: parking_lot::Mutex<Bytes>,
}

impl WsRelayFailure {
    fn io_error(&self) -> io::Error {
        io::Error::new(self.kind, self.cause.clone())
    }
}

#[derive(Debug)]
struct ObservedWs<S: WsCarrier> {
    _relay: RelayTask,
    inner: tokio::io::DuplexStream,

    pipe: relay_upload::Writer,
    failure: Option<WsRelayResult>,
    finished: UploadEnd<S::End>,
}

impl<S: WsCarrier> ObservedWs<S> {
    fn bridge(
        ws: tokio_tungstenite::WebSocketStream<S>,
        retain_carrier_failure: bool,
    ) -> anyhow::Result<Self> {
        let (inner, server) = tokio::io::duplex(65536);

        let (pipe, reader) = relay_upload::pipe();
        let failure = retain_carrier_failure.then(Arc::default);
        let relay = ws_bridge_relay(ws, server, reader, failure.clone());
        let (done, finished) = UploadEnd::channel();
        let task = RelayTask::spawn(async move {
            let _ = done.send(relay.await);
        })?;
        Ok(Self {
            inner,

            pipe,
            failure,
            _relay: task,
            finished,
        })
    }

    fn relay_failure(&self) -> Option<&WsRelayFailure> {
        self.failure.as_ref()?.get()
    }

    fn poll_upload_error<T>(
        &mut self,
        cx: &mut Context<'_>,
        error: io::Error,
    ) -> Poll<io::Result<T>> {
        let end = std::task::ready!(self.finished.poll(cx))?;
        if S::TRACK_PEER_END
            && relay_upload::is_terminator()
            && let Some(omission) = S::omission(end, &self.pipe)
        {
            return Poll::Ready(Err(omission));
        }
        S::shutdown_result(end)?;
        Poll::Ready(Err(error))
    }

    fn poll_pipe_write(
        &mut self,
        cx: &mut Context<'_>,
        write: impl FnOnce(
            Pin<&mut tokio::io::DuplexStream>,
            &mut Context<'_>,
        ) -> Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        let result = self
            .pipe
            .poll_write(cx, |cx| write(Pin::new(&mut self.inner), cx));
        match result {
            Poll::Ready(Err(error)) => {
                if let Some(failure) = self.relay_failure() {
                    return Poll::Ready(Err(failure.io_error()));
                }

                if S::TRACK_PEER_END && relay_upload::is_terminator() {
                    return self.poll_upload_error(cx, error);
                }
                Poll::Ready(Err(error))
            }
            result => result,
        }
    }
}

impl<S: WsCarrier> tokio::io::AsyncRead for ObservedWs<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.failure.is_none() || buf.remaining() == 0 {
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(())))
            && buf.filled().len() == before
            && let Some(failure) = self.relay_failure()
        {
            let mut buffered = failure.buffered.lock();
            if buffered.is_empty() {
                return Poll::Ready(Err(failure.io_error()));
            }
            let len = buffered.len().min(buf.remaining());
            buf.put_slice(&buffered[..len]);
            if len == buffered.len() {
                *buffered = Bytes::new();
            } else {
                buffered.advance(len);
            }
        }
        result
    }
}

impl<S: WsCarrier> tokio::io::AsyncWrite for ObservedWs<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut()
            .poll_pipe_write(cx, |inner, cx| inner.poll_write(cx, buf))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.get_mut()
            .poll_pipe_write(cx, |inner, cx| inner.poll_write_vectored(cx, bufs))
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(failure) = self.relay_failure() {
            return Poll::Ready(Err(failure.io_error()));
        }

        if let Err(error) = std::task::ready!(self.pipe.poll_flush(cx)) {
            return self.poll_upload_error(cx, error);
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(Pin::new(&mut self.inner).poll_shutdown(cx))?;
        Poll::Ready(std::task::ready!(self.finished.poll(cx)).and_then(S::shutdown_result))
    }
}

/// Background task that bridges a WebSocket stream to a duplex half.
/// Reads binary/text messages from the WebSocket and writes them to
/// the duplex; reads from the duplex and sends as binary WebSocket
/// messages.
async fn ws_bridge_relay<S: WsCarrier>(
    ws: tokio_tungstenite::WebSocketStream<S>,
    server: tokio::io::DuplexStream,
    pipe: relay_upload::Reader,
    failure: Option<WsRelayResult>,
) -> io::Result<S::End> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_tungstenite::tungstenite::error::ProtocolError;

    let (mut ws_sink, mut ws_stream) = ws.split();
    let (mut server_read, mut server_write) = tokio::io::split(server);

    // Keep the unforwarded part of a decoded frame if the upload fails while
    // the download is waiting for space in the duplex.
    let mut buffered = Bytes::new();
    // Shared by two futures in the same Send task, and touched only on close.
    let normal_close = AtomicBool::new(false);
    let download = async {
        loop {
            buffered = match ws_stream.next().await {
                Some(Ok(Message::Binary(data))) => data,
                Some(Ok(Message::Text(data))) => data.into(),
                Some(Ok(Message::Close(frame))) => {
                    if S::TRACK_PEER_END {
                        use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
                        normal_close.store(
                            frame.is_none_or(|frame| frame.code == CloseCode::Normal),
                            Ordering::Relaxed,
                        );
                    }
                    // The peer has finished sending. A flow-controlled Close
                    // reply must not hide EOF from the copy drain supervisor.
                    server_write.shutdown().await?;
                    continue;
                }
                Some(Ok(_)) => continue,
                Some(Err(error)) => {
                    tracing::debug!(%error, "ws bridge recv error");
                    return Err(error);
                }
                // A closed download also interrupts a still-unflushed upload.
                None => return Err(WsError::ConnectionClosed),
            };
            while !buffered.is_empty() {
                let n = server_write.write(&buffered).await?;
                if n == 0 {
                    return Err(io::Error::from(io::ErrorKind::WriteZero).into());
                }
                buffered.advance(n);
            }
            buffered = Bytes::new();
        }
    };

    let mut relayed = 0u64;
    let mut certain = true;

    let mut rejected_terminator = false;
    let result = async {
        let mut download = std::pin::pin!(download);
        let mut buf = vec![0u8; 65536];
        loop {
            let n = tokio::select! {
                result = download.as_mut() => return result,
                n = server_read.read(&mut buf) => n?,
            };
            if n == 0 {
                certain = false;
                return tokio::select! {
                    result = download.as_mut() => result,
                    result = ws_sink.close() => result,
                };
            }
            let through = relayed + n as u64;
            let send = async {
                // A Pong or Close can flush an already-started binary frame from a read poll.
                tokio::select! {
                    biased;
                    result = ws_sink.send(Message::Binary(buf[..n].to_vec().into())) => {

                        {
                            // Only a direct prequeue rejection proves which bytes were omitted.
                            rejected_terminator = S::TRACK_PEER_END
                                && matches!(result, Err(WsError::Protocol(ProtocolError::SendAfterClosing)))
                                && normal_close.load(Ordering::Relaxed)
                                && relay_upload::is_terminator();
                        }
                        result
                    },
                    result = download.as_mut() => result,
                }
            };

            let send = pipe.forward(through, |_| send);
            if let Err(error) = send.await {
                // The reader can flush part of an interrupted send. Only a
                // direct prequeue rejection leaves its wire extent known.
                certain = rejected_terminator;
                return Err(error);
            }
            relayed = through;
        }
    }
    .await;
    let result = async {
        let peer_closing = match result {
            Ok(()) => false,
            Err(WsError::ConnectionClosed) => true,
            Err(WsError::Protocol(ProtocolError::SendAfterClosing)) if rejected_terminator => true,
            Err(error) => return Err(error),
        };
        let mut ws = ws_sink
            .reunite(ws_stream)
            .expect("both halves of the same websocket");
        if peer_closing {
            // The reciprocal Close can still be buffered when the reader sees FIN.
            ws.flush().await?;
        }
        ws.get_mut().shutdown().await.map_err(WsError::Io)?;
        // A peer can wait for our TCP FIN before sending its own. Its Close
        // already ruled out any further messages, but a reset must still fail.
        if rejected_terminator && ws.next().await.transpose()?.is_some() {
            return Err(WsError::Protocol(ProtocolError::ReceivedAfterClosing));
        }
        Ok(ws.get_ref().completion(
            S::TRACK_PEER_END && peer_closing && certain && normal_close.load(Ordering::Relaxed),
            relayed,
            rejected_terminator,
        ))
    }
    .await;
    let error = match result {
        Ok(end) => return Ok(end),
        Err(WsError::Io(error)) => error,
        Err(error) => return Err(io::Error::other(error)),
    };
    let error = S::restore_reset(error);
    if let Some(failure) = failure {
        let error = if super::error::io_node_failure(&error) || super::io_target_failure(&error) {
            // We own the error and can keep provenance outside a shared cause too.
            error
        } else if let Some(error) = super::retain_typed_io_error(&error) {
            error
        } else {
            return Err(error);
        };
        // Publish before the duplex halves drop and wake a waiter with EOF or BrokenPipe.
        let failure = failure.get_or_init(|| WsRelayFailure {
            kind: error.kind(),
            cause: crate::SharedError::new(error.into()),
            buffered: parking_lot::Mutex::new(buffered),
        });
        return Err(failure.io_error());
    }
    Err(error)
}

mod grpc;
mod h2_io;
#[cfg(feature = "rprx")]
pub(super) mod relay_upload;
#[cfg(not(feature = "rprx"))]
#[path = "transport/relay_upload/off.rs"]
pub(super) mod relay_upload;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tunnel_tests;
pub(crate) mod xhttp;
