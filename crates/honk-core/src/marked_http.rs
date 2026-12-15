//! The one HTTP/1.1 GET honk's own downloads make, over a socket that carries
//! the process bypass mark before routing or over a stream the caller dialed.

use std::io::{self, BufRead, Read};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes};
use http::header::{
    ACCEPT_ENCODING, AUTHORIZATION, CONNECTION, CONTENT_ENCODING, HOST, LOCATION,
    PROXY_AUTHORIZATION,
};
use hyper::body::{Body as _, Incoming};
use hyper_util::rt::TokioIo;
use tokio::time::{Instant, timeout_at};
use tokio_rustls::{TlsConnector, rustls};

use crate::proxy::AsyncReadWrite;

type Stream = Box<dyn AsyncReadWrite>;

/// An answer whose body owns the connection it arrives on.
pub(crate) type Response = http::Response<ResponseBody>;

/// A download failure, with its stable output stage and original cause.
#[derive(Debug, thiserror::Error)]
#[error("{stage}")]
pub(crate) struct Error {
    pub(crate) stage: &'static str,
    #[source]
    pub(crate) source: Option<anyhow::Error>,
}

impl Error {
    pub(crate) fn caused(stage: &'static str, source: impl Into<anyhow::Error>) -> Self {
        Self {
            stage,
            source: Some(source.into()),
        }
    }

    pub(crate) fn socket_error(&self) -> Option<honk_outbound::socket_error::PhysicalSocketError> {
        self.source
            .as_ref()
            .and_then(|e| honk_outbound::socket_error::PhysicalSocketError::extract(e.as_ref()))
    }

    fn timeout() -> Self {
        Self::caused(
            "download_timeout",
            std::io::Error::new(std::io::ErrorKind::TimedOut, "HTTP download timed out"),
        )
    }
}

impl From<&'static str> for Error {
    fn from(stage: &'static str) -> Self {
        Self {
            stage,
            source: None,
        }
    }
}

/// The existing GET inputs after its connection and any TLS are ready.
pub(crate) struct Prepared<'a> {
    stream: Stream,
    url: std::borrow::Cow<'a, url::Url>,
    target: http::Uri,
    headers: http::HeaderMap,
}

struct Driver(tokio::task::JoinHandle<()>);

impl Driver {
    /// Ends the connection and waits until its stream is dropped.
    async fn close(mut self) {
        self.0.abort();
        let _ = (&mut self.0).await;
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(crate) struct ResponseBody {
    body: Payload,
    driver: Driver,
}

#[cfg(feature = "clash-api")]
impl ResponseBody {
    pub(crate) async fn chunk(&mut self) -> Result<Option<Bytes>, Error> {
        // The archive writer enforces its own limit as it writes each chunk.
        self.body.chunk(None, usize::MAX).await
    }
}

/// A temporary lack of input between Hyper frames must not look like EOF to gzip.
#[derive(Default)]
struct Input {
    bytes: Bytes,
    eof: bool,
}

impl BufRead for Input {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.bytes.is_empty() && !self.eof {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        Ok(&self.bytes)
    }

    fn consume(&mut self, amt: usize) {
        self.bytes.advance(amt);
    }
}

impl Read for Input {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.fill_buf()?.read(buf)?;
        self.consume(n);
        Ok(n)
    }
}

type Alloc = brotli::reader::StandardAlloc;

enum Decoder {
    Identity,
    Gzip(Box<flate2::bufread::MultiGzDecoder<Input>>),
    Br(Box<brotli::BrotliState<Alloc, Alloc, Alloc>>, Input),
    Rejected,
}

enum Step<'a> {
    Output(usize),
    Refill(&'a mut Input),
}

impl Decoder {
    fn new(headers: &http::HeaderMap) -> Self {
        let mut values = headers.get_all(CONTENT_ENCODING).iter();
        let Some(first) = values.next() else {
            return Self::Identity;
        };
        let Ok(value) = first.to_str() else {
            return Self::Rejected;
        };
        let value = value.trim();
        if values.next().is_some() {
            Self::Rejected
        } else if value.eq_ignore_ascii_case("identity") {
            Self::Identity
        } else if value.eq_ignore_ascii_case("gzip") || value.eq_ignore_ascii_case("x-gzip") {
            Self::Gzip(Box::new(flate2::bufread::MultiGzDecoder::new(
                Input::default(),
            )))
        } else if value.eq_ignore_ascii_case("br") {
            // HTTP br uses the standard window, not the large-window extension.
            Self::Br(
                Box::new(brotli::BrotliState::new_strict(
                    Alloc::default(),
                    Alloc::default(),
                    Alloc::default(),
                )),
                Input::default(),
            )
        } else {
            Self::Rejected
        }
    }

    /// Return plaintext or the exhausted frame to refill. Even after a Brotli
    /// end marker we need HTTP EOF, so trailing data cannot escape the cap.
    fn decode(&mut self, out: &mut [u8]) -> Result<Step<'_>, Error> {
        match self {
            Self::Gzip(gz) => match gz.read(out) {
                Ok(n) => Ok(Step::Output(n)),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(Step::Refill(gz.get_mut())),
                Err(_) => Err("http_failed".into()),
            },
            Self::Br(state, input) => {
                use brotli::BrotliResult::*;
                let mut remaining = input.bytes.len();
                let mut consumed = 0;
                let mut written = 0;
                let result = brotli::BrotliDecompressStream(
                    &mut remaining,
                    &mut consumed,
                    &input.bytes,
                    &mut out.len(),
                    &mut written,
                    out,
                    &mut 0,
                    state,
                );
                input.consume(consumed);
                match result {
                    ResultFailure => Err("http_failed".into()),
                    ResultSuccess if remaining != 0 => Err("http_failed".into()),
                    NeedsMoreInput if input.eof => Err("http_failed".into()),
                    _ if written != 0 || input.eof => Ok(Step::Output(written)),
                    _ => Ok(Step::Refill(input)),
                }
            }
            _ => Err("content_encoding_rejected".into()),
        }
    }
}

struct Payload {
    incoming: Incoming,
    decoder: Decoder,
    wire: usize,
}

impl Payload {
    fn from_response(response: http::Response<Incoming>) -> http::Response<Self> {
        let decoder = Decoder::new(response.headers());
        response.map(|incoming| Self {
            incoming,
            decoder,
            wire: 0,
        })
    }

    async fn chunk(
        &mut self,
        deadline: Option<Deadline>,
        max_bytes: usize,
    ) -> Result<Option<Bytes>, Error> {
        let mut output = Vec::new();
        loop {
            let refill = if matches!(self.decoder, Decoder::Identity) {
                None
            } else {
                // A single frame can expand into many chunks without socket I/O.
                tokio::task::consume_budget().await;
                if deadline
                    .is_some_and(|d| Instant::now() >= d.idle.map_or(d.headers, |(_, end)| end))
                {
                    return Err(Error::timeout());
                }
                output.resize((16 * 1024).min(max_bytes.saturating_add(1)), 0);
                match self.decoder.decode(&mut output)? {
                    Step::Output(0) => return Ok(None),
                    Step::Output(n) => {
                        output.truncate(n);
                        return Ok(Some(output.into()));
                    }
                    Step::Refill(input) => Some(input),
                }
            };
            let next = next_chunk(&mut self.incoming);
            let chunk = match deadline {
                Some(d) => {
                    let by = d
                        .idle
                        .map_or(d.headers, |(pause, end)| end.min(Instant::now() + pause));
                    timeout_at(by, next).await.map_err(|_| Error::timeout())?
                }
                None => next.await,
            }
            .map_err(|e| Error::caused("http_failed", e))?;
            if let Some(data) = &chunk {
                if data.len() > max_bytes.saturating_sub(self.wire) {
                    return Err("asset_too_large".into());
                }
                self.wire += data.len();
            }
            let Some(input) = refill else {
                return Ok(chunk);
            };
            match chunk {
                Some(data) => input.bytes = data,
                None => input.eof = true,
            }
        }
    }
}

async fn next_chunk(body: &mut Incoming) -> hyper::Result<Option<Bytes>> {
    while let Some(frame) = std::future::poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx)).await {
        if let Ok(data) = frame?.into_data() {
            return Ok(Some(data));
        }
    }
    Ok(None)
}

/// reqwest has no socket-mark hook; keep Hyper's framing on our marked dialer.
pub(crate) struct Client {
    /// `None` only for [`Client::plain`], which never dials `https`.
    tls: Option<TlsConnector>,
}

#[cfg(any(test, target_os = "android"))]
fn android_download_roots() -> Result<rustls::RootCertStore, rustls::Error> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .roots
        .reserve_exact(webpki_root_certs::TLS_SERVER_ROOT_CERTS.len());
    for der in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
        roots.add(der.clone())?;
    }
    Ok(roots)
}

impl Client {
    /// Fallible where `reqwest::Client::new` panics: a TLS setup failure must
    /// fail the download, not the task running it.
    pub(crate) fn new() -> anyhow::Result<Self> {
        #[cfg(not(target_os = "android"))]
        use rustls_platform_verifier::BuilderVerifierExt;

        let provider = rustls::crypto::CryptoProvider::get_default()
            .cloned()
            .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?;
        #[cfg(not(target_os = "android"))]
        let builder = builder.with_platform_verifier()?;
        #[cfg(target_os = "android")]
        let builder = builder.with_root_certificates(android_download_roots()?);
        let mut config = builder.with_no_client_auth();
        config.alpn_protocols.push(b"http/1.1".to_vec());
        Ok(Self {
            tls: Some(TlsConnector::from(Arc::new(config))),
        })
    }

    /// A client for `http` only: no TLS config, so no system CA store.
    pub(crate) fn plain() -> Self {
        Self { tls: None }
    }

    #[cfg(all(test, any(feature = "clash-api", feature = "native-api")))]
    pub(crate) fn with_tls(config: rustls::ClientConfig) -> Self {
        Self {
            tls: Some(TlsConnector::from(Arc::new(config))),
        }
    }

    async fn connect(&self, uri: &http::Uri, timeout: Duration) -> anyhow::Result<Stream> {
        let host = uri
            .host()
            .ok_or_else(|| anyhow::anyhow!("HTTP URL has no host"))?;
        let port = uri
            .port_u16()
            .unwrap_or(if uri.scheme_str() == Some("https") {
                443
            } else {
                80
            });
        let addresses =
            honk_outbound::bootstrap::resolve_with(honk_outbound::bootstrap::global(), host)
                .await?;
        let addresses: Vec<_> = addresses
            .into_iter()
            .map(|ip| std::net::SocketAddr::new(ip, port))
            .collect();
        let stream = honk_outbound::util::connect_marked_resolved(
            &addresses,
            Some(honk_outbound::util::bypass_mark()),
            timeout,
        )
        .await?;
        self.tls(Box::new(stream), uri).await
    }

    async fn tls(&self, stream: Stream, uri: &http::Uri) -> anyhow::Result<Stream> {
        match uri.scheme_str() {
            Some("https") => {
                let host = uri
                    .host()
                    .ok_or_else(|| anyhow::anyhow!("HTTPS URL has no host"))?;
                let name = rustls::pki_types::ServerName::try_from(
                    host.trim_matches(['[', ']']).to_owned(),
                )?;
                let tls = self
                    .tls
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("HTTPS needs a TLS client"))?;
                Ok(Box::new(tls.connect(name, stream).await?))
            }
            Some("http") => Ok(stream),
            _ => anyhow::bail!("unsupported HTTP URL scheme"),
        }
    }

    /// Execute one GET; the caller owns redirects and the whole-body deadline.
    pub(crate) async fn get(
        &self,
        url: &url::Url,
        headers: &http::HeaderMap,
        timeout: Duration,
    ) -> anyhow::Result<Response> {
        send(self.prepare(url, headers, timeout).await?)
            .await
            .map_err(Into::into)
    }

    /// Prepare the direct GET, including environment proxy CONNECT and TLS.
    pub(crate) async fn prepare(
        &self,
        url: &url::Url,
        headers: &http::HeaderMap,
        timeout: Duration,
    ) -> anyhow::Result<Prepared<'static>> {
        let mut url = url.clone();
        let mut headers = headers.clone();
        normalize_url(&mut url, &mut headers)?;
        let uri: http::Uri = url.as_str().parse()?;
        anyhow::ensure!(
            matches!(uri.scheme_str(), Some("http" | "https")),
            "unsupported HTTP URL scheme"
        );
        let proxy = hyper_util::client::proxy::matcher::Matcher::from_env().intercept(&uri);
        let mut stream = self
            .connect(proxy.as_ref().map_or(&uri, |proxy| proxy.uri()), timeout)
            .await?;
        let target: http::Uri = if let Some(proxy) = &proxy {
            if uri.scheme_str() == Some("https") {
                let authority =
                    format!("{}:{}", uri.host().unwrap(), uri.port_u16().unwrap_or(443));
                let mut tunnel = http::Request::builder()
                    .method(http::Method::CONNECT)
                    .uri(&authority)
                    .header(HOST, &authority);
                if let Some(auth) = proxy.basic_auth() {
                    tunnel = tunnel.header(PROXY_AUTHORIZATION, auth);
                }
                let (mut sender, connection) =
                    hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
                let driver = Driver(tokio::spawn(async move {
                    let _ = connection.with_upgrades().await;
                }));
                let response = sender.send_request(tunnel.body(String::new())?).await;
                let upgraded = match response {
                    Ok(response) if response.status().is_success() => hyper::upgrade::on(response)
                        .await
                        .map_err(anyhow::Error::from),
                    Ok(_) => Err(anyhow::anyhow!("HTTP proxy refused CONNECT")),
                    Err(error) => Err(error.into()),
                };
                drop(driver);
                stream = self.tls(Box::new(TokioIo::new(upgraded?)), &uri).await?;
                uri.path_and_query()
                    .map_or("/", |path| path.as_str())
                    .parse()?
            } else {
                if !headers.contains_key(PROXY_AUTHORIZATION)
                    && let Some(auth) = proxy.basic_auth()
                {
                    headers.insert(PROXY_AUTHORIZATION, auth.clone());
                }
                uri.clone()
            }
        } else {
            uri.path_and_query()
                .map_or("/", |path| path.as_str())
                .parse()?
        };
        Ok(Prepared {
            stream,
            url: std::borrow::Cow::Owned(url),
            target,
            headers,
        })
    }

    /// Prepare a GET over the caller's stream, with TLS complete by `by`.
    pub(crate) async fn prepare_over<'a>(
        &self,
        stream: Stream,
        url: &'a url::Url,
        headers: &http::HeaderMap,
        by: Instant,
    ) -> Result<Prepared<'a>, Error> {
        if !matches!(url.scheme(), "http" | "https") {
            return Err("invalid_source".into());
        }
        let uri: http::Uri = url
            .as_str()
            .parse()
            .map_err(|error| Error::caused("invalid_source", error))?;
        let target = http::Uri::from(uri.path_and_query().ok_or("invalid_source")?.clone());
        let stream = timeout_at(by, self.tls(stream, &uri))
            .await
            .map_err(|_| Error::timeout())?
            .map_err(|error| Error::caused("tls_failed", error))?;
        Ok(Prepared {
            stream,
            url: std::borrow::Cow::Borrowed(url),
            target,
            headers: headers.clone(),
        })
    }

    /// Run I/O on a supplied stream. Once Hyper starts, cancellation stops only
    /// its caller-side I/O, never the final close and join of the driver.
    #[cfg(feature = "native-api")]
    pub(crate) async fn get_over_joined(
        &self,
        stream: Stream,
        url: &url::Url,
        deadline: Instant,
        mut cancel: tokio::sync::watch::Receiver<bool>,
        max_bytes: usize,
    ) -> Result<Reply, Error> {
        let mut driver = None;
        let io = async {
            let prepared = self
                .prepare_over(stream, url, &http::HeaderMap::new(), deadline)
                .await?;
            let (mut sender, request, owner) = start_get(prepared)
                .await
                .map_err(|e| Error::caused("http_failed", e))?;
            driver = Some(owner);
            let response = sender
                .send_request(request)
                .await
                .map_err(|e| Error::caused("http_failed", e))?;
            let (parts, mut body) = Payload::from_response(response).into_parts();
            read_body(
                parts,
                &mut body,
                |status, _| status.is_success(),
                deadline.into(),
                max_bytes,
            )
            .await
        };
        let result = tokio::select! {
            biased;
            _ = cancel.wait_for(|stop| *stop) => Err("cancelled".into()),
            _ = tokio::time::sleep_until(deadline) => Err(Error::timeout()),
            result = io => result,
        };
        if let Some(driver) = driver {
            driver.close().await;
        }
        result
    }
}

/// Send the prepared GET; only the actual response completes this future.
pub(crate) async fn send(prepared: Prepared<'_>) -> Result<Response, Error> {
    send_inner(prepared)
        .await
        .map_err(|error| Error::caused("http_failed", error))
}

async fn send_inner(prepared: Prepared<'_>) -> anyhow::Result<Response> {
    let (mut sender, request, driver) = start_get(prepared).await?;
    let response = sender.send_request(request).await?;
    Ok(Payload::from_response(response).map(|body| ResponseBody { body, driver }))
}

async fn start_get(
    prepared: Prepared<'_>,
) -> anyhow::Result<(
    hyper::client::conn::http1::SendRequest<String>,
    http::Request<String>,
    Driver,
)> {
    let Prepared {
        stream,
        url,
        target,
        mut headers,
    } = prepared;
    let host = url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("HTTP URL has no host"))?;
    let host = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    };
    for (name, value) in [
        (HOST, host.as_str()),
        (CONNECTION, "close"),
        (ACCEPT_ENCODING, "gzip, br"),
    ] {
        if !headers.contains_key(&name) {
            headers.insert(name, value.parse()?);
        }
    }
    let mut request = http::Request::new(String::new());
    *request.uri_mut() = target;
    *request.headers_mut() = headers;
    let (sender, connection) = hyper::client::conn::http1::Builder::new()
        .max_headers(64)
        .max_buf_size(32768)
        .handshake::<_, String>(TokioIo::new(stream))
        .await?;
    let driver = Driver(tokio::spawn(async move {
        let _ = connection.await;
    }));
    Ok((sender, request, driver))
}

/// The answer to one GET. `body` is empty unless the caller wanted it.
pub(crate) struct Reply {
    pub(crate) status: http::StatusCode,
    /// Unchecked, so a caller that follows it can reject one that is not text.
    pub(crate) location: Option<http::HeaderValue>,
    pub(crate) subscription_userinfo: Option<http::HeaderValue>,
    pub(crate) body: Arc<[u8]>,
}

/// When a GET gives up. The answer's headers have to arrive by `headers`.
/// Without `idle` the body has to be complete by then as well; with
/// `idle: Some((pause, end))` it may run until `end`, as long as no wait for
/// more of it lasts `pause`.
#[derive(Clone, Copy)]
pub(crate) struct Deadline {
    pub(crate) headers: Instant,
    pub(crate) idle: Option<(Duration, Instant)>,
}

impl From<Instant> for Deadline {
    fn from(at: Instant) -> Self {
        Self {
            headers: at,
            idle: None,
        }
    }
}

/// Reads the body of `response` when `wants_body` accepts its status and
/// headers, so an unwanted answer is neither waited for nor size checked.
/// The connection is closed before this returns. Errors name the stage that
/// failed.
pub(crate) async fn read(
    response: Response,
    wants_body: fn(http::StatusCode, &http::HeaderMap) -> bool,
    deadline: Deadline,
    max_bytes: usize,
) -> Result<Reply, Error> {
    let (parts, mut body) = response.into_parts();
    let result = read_body(parts, &mut body.body, wants_body, deadline, max_bytes).await;
    body.driver.close().await;
    result
}

async fn read_body(
    parts: http::response::Parts,
    body: &mut Payload,
    wants_body: fn(http::StatusCode, &http::HeaderMap) -> bool,
    deadline: Deadline,
    max_bytes: usize,
) -> Result<Reply, Error> {
    let status = parts.status;
    let location = parts.headers.get(LOCATION).cloned();
    let subscription_userinfo = parts.headers.get("subscription-userinfo").cloned();
    if !wants_body(status, &parts.headers) {
        return Ok(Reply {
            status,
            location,
            subscription_userinfo,
            body: Arc::from([]),
        });
    }
    let size = body.incoming.size_hint();
    let identity = matches!(body.decoder, Decoder::Identity);
    // An empty transfer cannot carry a coded representation, even of an empty file.
    if matches!(body.decoder, Decoder::Rejected) || !identity && size.exact() == Some(0) {
        return Err("content_encoding_rejected".into());
    }
    if size.upper().is_some_and(|size| size > max_bytes as u64) {
        return Err("asset_too_large".into());
    }
    // Only an identity Content-Length is also the exact plaintext size.
    let mut sized: Option<Arc<[u8]>> = size
        .exact()
        .filter(|_| identity)
        .map(|length| std::iter::repeat_n(0, length as usize).collect());
    let mut grown = Vec::new();
    let mut received = 0;
    while let Some(data) = body.chunk(Some(deadline), max_bytes).await? {
        if data.len() > max_bytes.saturating_sub(received) {
            return Err("asset_too_large".into());
        }
        match sized.as_mut() {
            Some(buffer) => Arc::get_mut(buffer)
                .expect("a new buffer is unshared")
                .get_mut(received..received + data.len())
                .ok_or("http_failed")?
                .copy_from_slice(&data),
            None => grown.extend_from_slice(&data),
        }
        received += data.len();
    }
    match sized {
        Some(buffer) if buffer.len() == received => Ok(Reply {
            status,
            location,
            subscription_userinfo,
            body: buffer,
        }),
        Some(_) => Err("http_failed".into()),
        None => Ok(Reply {
            status,
            location,
            subscription_userinfo,
            body: grown.into(),
        }),
    }
}

/// The redirect statuses a caller follows when they carry a Location. Every
/// request here is a bodiless GET, so 303 and 301/302 need no method change.
pub(crate) fn followed_redirect(status: http::StatusCode) -> bool {
    matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
}

/// Move initial URL credentials into headers before a caller follows redirects.
pub(crate) fn normalize_url(
    url: &mut url::Url,
    headers: &mut http::HeaderMap,
) -> anyhow::Result<()> {
    if (!url.username().is_empty() || url.password().is_some())
        && !headers.contains_key(AUTHORIZATION)
    {
        headers.insert(AUTHORIZATION, basic_auth(url.username(), url.password())?);
    }
    url.set_fragment(None);
    let _ = url.set_username("");
    let _ = url.set_password(None);
    Ok(())
}

fn basic_auth(username: &str, password: Option<&str>) -> anyhow::Result<http::HeaderValue> {
    use base64::Engine;
    let decode = |text: &str| {
        percent_encoding::percent_decode_str(text)
            .decode_utf8_lossy()
            .into_owned()
    };
    let credentials = format!(
        "{}:{}",
        decode(username),
        decode(password.unwrap_or_default())
    );
    let mut value: http::HeaderValue = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(credentials)
    )
    .parse()?;
    value.set_sensitive(true);
    Ok(value)
}

#[cfg(test)]
mod tests;
