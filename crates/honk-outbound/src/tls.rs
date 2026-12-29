//! BoringSSL TLS client with native and Chrome-oriented profiles plus ECH.
//!
//! The emulation configures GREASE, permuted extensions, hybrid key shares,
//! ALPS and certificate compression; it does not promise exact browser identity.
//!
//! ECH: when a node carries an ECHConfigList (`ech_config` / `ech_config_path`)
//! the connector offers real ECH via `SSL_set1_ech_config_list`; `ech_enabled`
//! without a static config triggers DNS HTTPS-RR discovery (RFC 9460) at
//! connect time. Chrome sends ECH GREASE if no supported config is selected.
//!
//! Controlled by global config: tls_implementation ("tls"|"utls"), utls_imitate
//! (only the Chrome profile exists; other values warn and fall back).

use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};

use anyhow::Context as _;
use boring::error::ErrorStack;
use boring::ssl::{
    CertificateCompressionAlgorithm, CertificateCompressor, ConnectConfiguration, SslConnector,
    SslContextBuilder, SslMethod, SslVerifyMode, SslVersion,
};
use boring::x509::X509;
use boring::x509::store::X509StoreBuilder;
use foreign_types::ForeignTypeRef;
pub use honk_config::node::parse_pin_sha256;
use honk_config::node::{
    Node, decode_and_validate_ech_config_list, ech_discovery_name, has_selectable_ech_v13,
};

mod record;
pub use record::RecordReader;

/// TLS client stream produced by [`TlsConnector::connect`].
pub type TlsStream<S> = tokio_boring::SslStream<RecordReader<S>>;

// BoringSSL's SSL_CTX_set_read_ahead is a compatibility stub. Coalesce the
// record header and ciphertext below SSL_read. Vision may lend the raw fd
// immediately after a record, so even one byte of lookahead would be lost.
#[derive(Clone, Copy, Debug)]
pub(crate) enum RecordReads {
    Buffered,
    Exact,
}

impl RecordReads {
    pub(crate) fn for_node(node: &Node) -> Self {
        if node.vless().is_some_and(|v| v.is_vision()) {
            Self::Exact
        } else {
            Self::Buffered
        }
    }

    pub(crate) fn wrap<S>(self, stream: S) -> RecordReader<S> {
        RecordReader::new(stream, self)
    }
}

type RelayWrite<S> =
    fn(&mut S, &mut std::task::Context<'_>, &[u8]) -> std::task::Poll<io::Result<usize>>;

/// Greedy-read wrapper for TLS streams.
///
/// BoringSSL `SSL_read` returns at most one record (~16 KiB) per call, so
/// a relay loop with a larger buffer would otherwise run a full
/// read→write iteration per record. Drain the inner stream until the
/// caller's buffer is full or the inner stream pends, delivering one
/// batch per wakeup. Only established relay streams opt into bulk writes.
#[derive(Debug)]
pub struct BatchRead<S> {
    inner: S,
    pending_error: Option<io::Error>,
    write: Option<RelayWrite<S>>,
}

impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> BatchRead<TlsStream<S>> {
    pub(crate) fn relay(inner: TlsStream<S>) -> Self {
        Self {
            write: Some(record::relay_write),
            ..Self::new(inner)
        }
    }
}

impl<S> BatchRead<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            pending_error: None,
            write: None,
        }
    }

    pub(crate) fn get_ref(&self) -> &S {
        &self.inner
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for BatchRead<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        use std::task::Poll;
        let start = buf.filled().len();
        loop {
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            if let Some(error) = self.pending_error.take() {
                return Poll::Ready(Err(error));
            }
            let before = buf.filled().len();
            match std::pin::Pin::new(&mut self.inner).poll_read(cx, buf) {
                Poll::Ready(Ok(())) => {
                    if buf.filled().len() == before {
                        return Poll::Ready(Ok(())); // EOF: deliver what we have
                    }
                }
                Poll::Ready(Err(error)) => {
                    if buf.filled().len() > start {
                        self.pending_error = Some(error);
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(error));
                }
                Poll::Pending => {
                    return if buf.filled().len() > start {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Pending
                    };
                }
            }
        }
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for BatchRead<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        if let Some(write) = self.write {
            return write(&mut self.inner, cx, buf);
        }
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> std::task::Poll<io::Result<usize>> {
        if self.write.is_some() {
            let first = bufs
                .iter()
                .find(|s| !s.is_empty())
                .map_or(&[][..], |s| &s[..]);
            return self.poll_write(cx, first);
        }
        std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

// Chrome's TLS 1.3 signature-algorithm list (order matters).
pub(crate) const CHROME_SIGALGS: &str = "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:\
     ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:\
     rsa_pss_rsae_sha512:rsa_pkcs1_sha512";
// Chrome 131+: MLKEM hybrid first. Requires boring's `mlkem` feature.
pub(crate) const CHROME_CURVES: &str = "X25519MLKEM768:X25519:P-256:P-384";
pub(crate) const CHROME_ALPN_WIRE: &[u8] = b"\x02h2\x08http/1.1";
const HTTP11_ALPN_WIRE: &[u8] = b"\x08http/1.1";

/// Chrome's TLS 1.2 cipher list (TLS 1.3 ciphers are implicit and always
/// lead). Order is irrelevant to JA4 (it sorts), the set is not.
pub(crate) const CHROME_CIPHER_LIST: &str = "ECDHE-ECDSA-AES128-GCM-SHA256:\
     ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:\
     ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:\
     ECDHE-RSA-CHACHA20-POLY1305:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:\
     AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA";

// BoringSSL group IDs (ssl.h) for SSL_set1_client_key_shares: Chrome sends
// exactly two shares, MLKEM hybrid then X25519.
const SSL_GROUP_X25519_MLKEM768: u16 = 0x11ec;
const SSL_GROUP_X25519: u16 = 29;

/// Brotli certificate-compression algorithm (RFC 8879), as advertised by Chrome.
pub(crate) struct BrotliCertCompression;

impl CertificateCompressor for BrotliCertCompression {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::BROTLI;
    const CAN_COMPRESS: bool = true;
    const CAN_DECOMPRESS: bool = true;

    fn compress<W: io::Write>(&self, input: &[u8], output: &mut W) -> io::Result<()> {
        // write_all + drop finalizes the brotli stream (same pattern as
        // boring's own cert-compression tests).
        let mut writer = brotli::CompressorWriter::new(output, 4096, 5, 22);
        io::Write::write_all(&mut writer, input)
    }

    fn decompress<W: io::Write>(&self, input: &[u8], output: &mut W) -> io::Result<()> {
        let mut reader = brotli::Decompressor::new(input, 4096);
        io::copy(&mut reader, output)?;
        Ok(())
    }
}

/// BoringSSL connector carrying per-node ECH settings and the global
/// fingerprint mode. Clone-cheap (Arc inside); build once per node.
#[derive(Clone, Debug)]
pub struct TlsConnector {
    reads: RecordReads,
    connector: SslConnector,
    chrome: bool,
    alps: bool,
    ech_config_list: Option<Arc<[u8]>>,
    /// `ech_enabled` without a static config: discover via DNS HTTPS RR at
    /// connect time. The active DNS generation decides whether this is required.
    ech_discovery: bool,
    ech_query_server_name: Option<Arc<str>>,
}

impl TlsConnector {
    /// Per-connection `Ssl` configuration: applies the parts of the Chrome
    /// profile that only exist per-SSL (permuted extensions, key shares,
    /// ALPS, ECH) — BoringSSL has no ctx-level API for these.
    fn configuration(&self, ech: Option<&[u8]>) -> anyhow::Result<ConnectConfiguration> {
        let mut cfg = self.connector.configure()?;
        if self.chrome {
            cfg.set_permute_extensions(true);
            set_chrome_key_shares_ssl_ref(&cfg)?;
            cfg.set_enable_ech_grease(true);
            if self.alps {
                add_chrome_alps(&mut cfg)?;
            }
        }
        if let Some(list) = ech {
            cfg.set_ech_config_list(list)?;
        }
        Ok(cfg)
    }

    pub(crate) async fn preflight_ech(&self, domain: &str) -> io::Result<Option<EchDiscovery>> {
        if self.ech_discovery
            && (self.ech_query_server_name.is_some() || ech_discovery_name(domain).is_none())
        {
            return discover_ech(domain, self.ech_query_server_name.as_deref())
                .await
                .map(Some);
        }
        Ok(None)
    }

    /// A tunnel cannot discover ECH locally or bypass strict policy with an IP name.
    pub(crate) fn discovers_ech(&self, domain: &str) -> io::Result<bool> {
        Ok(self.ech_discovery
            && (self.ech_query_server_name.is_some()
                || ech_discovery_name(domain).is_some()
                || crate::bootstrap::ech_required()?))
    }

    #[cfg(test)]
    pub(crate) fn context_ptr(&self) -> usize {
        self.connector.context().as_ptr() as usize
    }

    #[cfg(test)]
    pub(crate) fn is_chrome(&self) -> bool {
        self.chrome
    }

    /// TLS client handshake over `stream`, verifying the peer against
    /// `domain` (unless the node skips verification).
    pub async fn connect<S>(&self, domain: &str, stream: S) -> anyhow::Result<TlsStream<S>>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        self.handshake(domain, stream, None).await
    }

    pub(crate) async fn handshake<S>(
        &self,
        domain: &str,
        stream: S,
        discovery: Option<EchDiscovery>,
    ) -> anyhow::Result<TlsStream<S>>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let discovered = match discovery {
            Some(result) => result,
            None if self.ech_discovery => {
                discover_ech(domain, self.ech_query_server_name.as_deref()).await?
            }
            None => EchDiscovery::default(),
        };
        let ech = self
            .ech_config_list
            .as_deref()
            .or(discovered.config.as_deref());
        let mut cfg = self.configuration(ech)?;
        if discovered.required {
            cfg.set_min_proto_version(Some(SslVersion::TLS1_3))?;
        }
        match tokio_boring::connect(cfg, domain, self.reads.wrap(stream)).await {
            Ok(stream) => {
                if discovered.required && !stream.ssl().ech_accepted() {
                    anyhow::bail!("TLS peer did not accept required ECH");
                }
                if ech.is_some() {
                    tracing::debug!(
                        ech_accepted = stream.ssl().ech_accepted(),
                        sni = domain,
                        "TLS handshake completed"
                    );
                }
                Ok(stream)
            }
            Err(e) => {
                // ECH rejection: the server may hand us fresh retry configs.
                // NB: SSL_get0_ech_retry_configs asserts unless the failure
                // reason really is ECH_REJECTED — gate on the error text.
                let rejected = e.to_string().contains("ECH_REJECTED");
                if rejected
                    && let Some(ssl) = e.ssl()
                    && ssl.get_ech_retry_configs().is_some()
                {
                    tracing::debug!(
                        sni = domain,
                        "ECH rejected; server offered retry ECH configs (not persisted)"
                    );
                }
                if let Some(cause) = e
                    .as_io_error()
                    .and_then(crate::proxy::retain_typed_io_error)
                {
                    return Err(anyhow::Error::new(cause)
                        .context(format!("TLS handshake with {domain} failed")));
                }
                Err(anyhow::anyhow!("TLS handshake with {domain} failed: {e}"))
            }
        }
    }
}

/// Chrome sends X25519MLKEM768 and X25519 key shares, in that order.
/// BoringSSL exposes this only through FFI.
pub(crate) fn set_chrome_key_shares_ssl_ref(ssl: &boring::ssl::SslRef) -> anyhow::Result<()> {
    let shares = [SSL_GROUP_X25519_MLKEM768, SSL_GROUP_X25519];
    let ok = unsafe {
        boring_sys::SSL_set1_client_key_shares(ssl.as_ptr(), shares.as_ptr(), shares.len())
    };
    if ok != 1 {
        return Err(ErrorStack::get()).context("SSL_set1_client_key_shares");
    }
    Ok(())
}

/// Add h2 ALPS using the historical 0x4469 codepoint. The current uTLS
/// Chrome_133 profile uses 0x44cd; this compatibility choice is not parity.
pub(crate) fn add_chrome_alps(cfg: &mut ConnectConfiguration) -> anyhow::Result<()> {
    let ssl: &boring::ssl::SslRef = cfg;
    let ok = unsafe {
        boring_sys::SSL_set_alps_use_new_codepoint(ssl.as_ptr(), 0);
        boring_sys::SSL_add_application_settings(
            ssl.as_ptr(),
            b"h2".as_ptr(),
            2,
            std::ptr::null(),
            0,
        )
    };
    if ok != 1 {
        return Err(ErrorStack::get()).context("SSL_add_application_settings");
    }
    Ok(())
}

/// Mozilla root CAs (full DER certs) loaded into a BoringSSL store.
///
/// The store is built once per process (~150 parsed certs, ~0.8 MiB) and
/// every caller gets a refcounted clone (`X509_STORE_up_ref`) — with a
/// per-node-per-probe-cycle call pattern, building it fresh each time would
/// pin hundreds of megabytes in connector caches.
pub(crate) fn root_store() -> Result<boring::x509::store::X509Store, ErrorStack> {
    static ROOT_STORE: LazyLock<Option<boring::x509::store::X509Store>> =
        LazyLock::new(|| build_root_store().ok());
    match &*ROOT_STORE {
        Some(store) => Ok(store.clone()),
        None => build_root_store(),
    }
}

fn build_root_store() -> Result<boring::x509::store::X509Store, ErrorStack> {
    let mut builder = X509StoreBuilder::new()?;
    for der in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
        if let Ok(cert) = X509::from_der(der.as_ref()) {
            builder.add_cert(cert)?;
        }
    }
    Ok(builder.build())
}

/// Resolve the node's ECHConfigList, if any. Explicit `ech_config` wins over
/// `ech_config_path`. `ech_enabled` without configs is handled separately at
/// connect time via DNS HTTPS-RR discovery ([`discover_ech_config`]).
pub fn load_ech_config_list(node: &Node) -> anyhow::Result<Option<Vec<u8>>> {
    load_ech_config_list_with_reader(node, read_dependency)
}

fn read_dependency(path: &str) -> anyhow::Result<String> {
    std::fs::read_to_string(honk_config::paths::resolve_dependency_path(path))
        .context("cannot read ech_config_path")
}

fn load_ech_config_list_with_reader(
    node: &Node,
    read: impl FnOnce(&str) -> anyhow::Result<String>,
) -> anyhow::Result<Option<Vec<u8>>> {
    let Some(tls) = node.tls() else {
        return Ok(None);
    };
    let contents;
    let (encoded, field) = if let Some(inline) = &tls.ech_config {
        (inline.as_str(), "ech_config")
    } else if let Some(path) = &tls.ech_config_path {
        contents = read(path)?;
        (contents.as_str(), "ech_config_path")
    } else {
        return Ok(None);
    };
    decode_and_validate_ech_config_list(encoded)
        .map(Some)
        .map_err(anyhow::Error::msg)
        .context(field)
}

/// A rejected ECH configuration. It never carries the raw value or a file
/// path; a failed dependency read keeps only its I/O error kind.
#[derive(Debug, thiserror::Error)]
#[error("TLS ECH configuration rejected")]
pub struct TlsPreflightError {
    #[source]
    pub io: Option<io::Error>,
}

/// Check the TLS input node admission cannot see, the `ech_config_path` file,
/// without allocating an SSL_CTX or root store. Callers admit the node
/// collection first, which rejects malformed pins, ALPN and inline ECH.
/// Connectors are built lazily when a node first enters the active working set.
pub fn validate_connector_config(node: &Node) -> Result<(), TlsPreflightError> {
    validate_connector_config_with_ech_reader(node, read_dependency)
}

/// Check the same input using caller-authorized, captured ECH bytes.
/// Inline ECH takes precedence; this never performs discovery or constructs a connector.
pub fn validate_connector_config_with_ech_reader(
    node: &Node,
    read: impl FnOnce(&str) -> anyhow::Result<String>,
) -> Result<(), TlsPreflightError> {
    load_ech_config_list_with_reader(node, read).map_err(|cause| TlsPreflightError {
        io: cause.chain().find_map(|cause| {
            cause
                .downcast_ref::<io::Error>()
                .map(|error| io::Error::from(error.kind()))
        }),
    })?;
    Ok(())
}

static USE_CHROME_TLS: LazyLock<AtomicBool> = LazyLock::new(|| AtomicBool::new(false));

/// Called from ControlPlane startup with GlobalConfig.tls_implementation.
pub fn set_tls_mode(implementation: &str) {
    let chrome = implementation.eq_ignore_ascii_case("utls");
    USE_CHROME_TLS.store(chrome, Ordering::Release);
    tracing::info!(
        "TLS mode: {} (Chrome fingerprint={})",
        implementation,
        chrome
    );
}

/// Called from ControlPlane startup with GlobalConfig.utls_imitate.
///
/// Only the Chrome profile exists today; any other requested value warns and
/// falls back to it (dae accepts `chrome*`/`firefox`/`safari`/... here).
pub fn set_utls_imitate(imitate: &str) {
    let requested = imitate.trim();
    if requested.is_empty() || requested.starts_with("chrome") {
        return;
    }
    tracing::warn!(
        "utls_imitate '{}' is not implemented; only the Chrome profile is available, using it",
        requested
    );
}

/// Chrome fingerprint active (global `tls_implementation: utls`).
pub fn chrome_mode() -> bool {
    USE_CHROME_TLS.load(Ordering::Acquire)
}

/// Process-wide cache for DNS-discovered ECHConfigLists (RFC 9460 HTTPS RR).
struct EchCacheEntry {
    epoch: crate::util::NetworkEpoch,
    version: u64,
    config: Option<Arc<[u8]>>,
    expires: std::time::Instant,
}

const MAX_ECH_CACHE_ENTRIES: usize = 256;

static ECH_DISCOVERY_CACHE: LazyLock<
    parking_lot::Mutex<std::collections::HashMap<String, EchCacheEntry>>,
> = LazyLock::new(Default::default);

fn insert_ech_cache_entry(
    cache: &mut std::collections::HashMap<String, EchCacheEntry>,
    key: String,
    entry: EchCacheEntry,
    now: std::time::Instant,
) {
    if !cache.contains_key(&key) && cache.len() >= MAX_ECH_CACHE_ENTRIES {
        cache.retain(|_, existing| existing.expires > now);
        while cache.len() >= MAX_ECH_CACHE_ENTRIES {
            let Some(evict) = cache
                .iter()
                .min_by(|(k1, e1), (k2, e2)| e1.expires.cmp(&e2.expires).then_with(|| k1.cmp(k2)))
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            cache.remove(&evict);
        }
    }
    cache.insert(key, entry);
}

static ECH_CACHE_VERSION: AtomicU64 = AtomicU64::new(0);

/// Fence entries and outstanding lookups without taking a cache lock at DNS publication.
pub fn invalidate_ech_cache() {
    ECH_CACHE_VERSION.fetch_add(1, Ordering::AcqRel);
}

#[derive(Default)]
pub(crate) struct EchDiscovery {
    pub config: Option<Arc<[u8]>>,
    pub required: bool,
}

/// Return the HTTPS record's selected list, if available. A configured ECH leaf is authoritative.
pub async fn discover_ech_config(domain: &str) -> io::Result<Option<Arc<[u8]>>> {
    Ok(discover_ech(domain, None).await?.config)
}

pub(crate) fn missing_ech_upstream() -> io::Error {
    io::Error::other(
        anyhow::Error::new(crate::fault::LocalRefusal::Capability)
            .context("ECH query_server_name requires dns.ech_upstream"),
    )
}

pub(crate) async fn discover_ech(
    domain: &str,
    query_name: Option<&str>,
) -> io::Result<EchDiscovery> {
    let epoch = crate::util::current_network_epoch();
    let version = ECH_CACHE_VERSION.load(Ordering::Acquire);
    let Some(name) = ech_discovery_name(query_name.unwrap_or(domain)) else {
        return if crate::bootstrap::ech_required()? {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                anyhow::Error::new(crate::fault::LocalRefusal::Capability)
                    .context("ECH requires a DNS name"),
            ))
        } else {
            Ok(EchDiscovery::default())
        };
    };
    let key = name.to_ascii_lowercase();
    // Check admission even on hits: a paused generation or a host network resolver
    // cannot authorize an answer retained by an earlier DNS policy.
    let lookup = crate::bootstrap::ech_lookup(&key)
        .and_then(|lookup| match lookup {
            None if query_name.is_some() => Err(missing_ech_upstream()),
            _ => Ok(lookup),
        })
        .map_err(|error| {
            if crate::util::socket_protection_refused(&error) {
                error
            } else {
                epoch.check().err().unwrap_or(error)
            }
        })?;
    let required = lookup.is_some();
    if !required && crate::bootstrap::has_network_resolver() {
        return Ok(EchDiscovery::default());
    }
    let check_current = || {
        epoch.check()?;
        if version != ECH_CACHE_VERSION.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                anyhow::Error::new(crate::proxy::PacketRejection::Cancelled)
                    .context("ECH resolver changed"),
            ));
        }
        Ok(())
    };
    if let Some(hit) = ECH_DISCOVERY_CACHE.lock().get(&key)
        && hit.epoch == epoch
        && hit.version == version
        && (!required || hit.config.is_some())
        && hit.expires > std::time::Instant::now()
    {
        check_current()?;
        return Ok(EchDiscovery {
            config: hit.config.clone(),
            required,
        });
    }
    let query = async {
        match lookup {
            Some(lookup) => crate::bootstrap::parse_https_rr_ech(&lookup.await?),
            None => crate::bootstrap::query_ech_config(&key).await,
        }
    };
    let result = tokio::time::timeout(std::time::Duration::from_secs(3), query)
        .await
        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
    if !result
        .as_ref()
        .is_err_and(crate::util::socket_protection_refused)
    {
        epoch.check()?;
    }
    let (config, ttl) = match result {
        Ok(Some((bytes, ttl))) if has_selectable_ech_v13(&bytes) => {
            (Some(Arc::<[u8]>::from(bytes)), ttl.min(86_400))
        }
        Ok(_) if required => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "no selectable ECH configuration in HTTPS answer",
            ));
        }
        Ok(_) => (None, 300),
        Err(error) if required || crate::util::socket_protection_refused(&error) => {
            return Err(error);
        }
        Err(_) => {
            check_current()?;
            return Ok(EchDiscovery::default());
        }
    };
    let mut cache = ECH_DISCOVERY_CACHE.lock();
    check_current()?;
    if ttl != 0 {
        let now = std::time::Instant::now();
        insert_ech_cache_entry(
            &mut cache,
            key,
            EchCacheEntry {
                epoch,
                version,
                config: config.clone(),
                expires: now + std::time::Duration::from_secs(u64::from(ttl)),
            },
            now,
        );
    }
    Ok(EchDiscovery { config, required })
}

/// Build the shared BoringSSL trust and protocol defaults.
///
/// `SslConnector::builder` parses the OS CA bundle into the context's own
/// cert store (~0.8 MiB of C heap) and `set_verify_cert_store` would only
/// override it for verification, leaving that copy resident. Replacing the
/// store itself frees the copy and shares the process-wide one.
fn base_builder(skip_cert_verify: bool) -> anyhow::Result<boring::ssl::SslConnectorBuilder> {
    let mut builder = SslConnector::builder(SslMethod::tls())?;
    builder.set_min_proto_version(Some(SslVersion::TLS1_2))?;
    builder.set_max_proto_version(Some(SslVersion::TLS1_3))?;
    builder.set_cert_store(root_store()?);
    builder.set_verify(if skip_cert_verify {
        SslVerifyMode::NONE
    } else {
        SslVerifyMode::PEER
    });
    Ok(builder)
}

/// Everything that shapes an `SslConnector` context. Building one costs the
/// OS CA bundle parse (several ms of CPU, transient C heap), so dials share
/// contexts per shape instead of building one per connection.
#[derive(Clone, PartialEq, Eq, Hash)]
struct ConnectorKey {
    reality: bool,
    skip_verify: bool,
    pin: Option<[u8; 32]>,
    alpn: Option<Vec<u8>>,
    chrome: bool,
}

/// Shapes only multiply with distinct pins or ALPN overrides; past this the
/// cache restarts empty. Handshakes in flight keep their own context clone.
// ponytail: restart-on-full instead of an LRU; add one if pinned fleets thrash it.
const MAX_SHARED_CONNECTORS: usize = 128;

fn shared_connector(
    key: ConnectorKey,
    build: impl FnOnce() -> anyhow::Result<SslConnector>,
) -> anyhow::Result<SslConnector> {
    static CACHE: LazyLock<
        parking_lot::Mutex<std::collections::HashMap<ConnectorKey, SslConnector>>,
    > = LazyLock::new(Default::default);
    let mut cache = CACHE.lock();
    if let Some(connector) = cache.get(&key) {
        return Ok(connector.clone());
    }
    let connector = build()?;
    if cache.len() >= MAX_SHARED_CONNECTORS {
        cache.clear();
    }
    cache.insert(key, connector.clone());
    Ok(connector)
}

/// Custom verify callback matching the peer leaf certificate's SHA-256
/// against a configured pin (`pinSHA256` semantics: replaces PKI chain and
/// hostname verification entirely).
pub fn pin_sha256_custom_verify(
    pin: [u8; 32],
) -> impl Fn(&mut boring::ssl::SslRef) -> Result<(), boring::ssl::SslVerifyError> + Send + Sync + 'static
{
    move |ssl| {
        let matches = ssl
            .peer_certificate()
            .and_then(|cert| cert.digest(boring::hash::MessageDigest::sha256()).ok())
            .is_some_and(|digest| digest.as_ref() == pin);
        if matches {
            Ok(())
        } else {
            Err(boring::ssl::SslVerifyError::Invalid(
                boring::ssl::SslAlert::BAD_CERTIFICATE,
            ))
        }
    }
}

pub(crate) fn apply_chrome_ctx(builder: &mut SslContextBuilder) -> anyhow::Result<()> {
    builder.set_grease_enabled(true);
    builder.set_sigalgs_list(CHROME_SIGALGS)?;
    builder.set_curves_list(CHROME_CURVES)?;
    builder.add_certificate_compression_algorithm(BrotliCertCompression)?;
    Ok(())
}

pub fn build_connector(node: &Node) -> anyhow::Result<TlsConnector> {
    let tls = node.tls().ok_or_else(|| {
        anyhow::anyhow!(
            "internal configuration error: node '{}' protocol '{}' has no TLS options",
            node.name,
            node.protocol().as_str()
        )
    })?;
    let chrome = chrome_mode();
    let ech_config_list = load_ech_config_list(node)?;

    let pin = match tls.pin_sha256.as_deref() {
        Some(s) => Some(parse_pin_sha256(s).ok_or_else(|| {
            // pinSHA256 is a security assertion: an unparseable pin
            // must fail closed, never degrade to plain PKI.
            anyhow::anyhow!(
                "node '{}': invalid tls_pin_sha256 (expected 64 hex chars)",
                node.name
            )
        })?),
        None => None,
    };
    let custom_alpn = if tls.alpn.is_empty() {
        None
    } else {
        node.validate_protocol()?;
        let mut wire = Vec::with_capacity(tls.alpn.iter().map(|proto| 1 + proto.len()).sum());
        for proto in &tls.alpn {
            wire.push(proto.len() as u8);
            wire.extend_from_slice(proto.as_bytes());
        }
        Some(wire)
    };
    let websocket = node
        .transport()
        .is_some_and(|transport| transport.transport == "ws");
    let alps = chrome
        && if tls.alpn.is_empty() {
            !websocket
        } else {
            tls.alpn.iter().any(|protocol| protocol == "h2")
        };
    let default_alpn = if node
        .transport()
        .is_some_and(|transport| matches!(transport.transport.as_str(), "grpc" | "xhttp"))
    {
        Some(b"\x02h2".as_slice())
    } else {
        chrome.then_some(if websocket {
            HTTP11_ALPN_WIRE
        } else {
            CHROME_ALPN_WIRE
        })
    };
    let alpn_wire = custom_alpn.as_deref().or(default_alpn);
    let skip_verify = tls.skip_cert_verify || pin.is_some();
    let key = ConnectorKey {
        reality: false,
        skip_verify,
        pin,
        alpn: alpn_wire.map(<[u8]>::to_vec),
        chrome,
    };
    let connector = shared_connector(key, || {
        let mut builder = base_builder(skip_verify)?;
        if let Some(pin) = pin {
            builder.set_custom_verify_callback(SslVerifyMode::PEER, pin_sha256_custom_verify(pin));
        }
        if chrome {
            apply_chrome_ctx(&mut builder)?;
        }
        if let Some(alpn_wire) = alpn_wire {
            builder.set_alpn_protos(alpn_wire)?;
        }
        Ok(builder.build())
    })?;

    Ok(TlsConnector {
        connector,
        chrome,
        alps,
        reads: RecordReads::for_node(node),
        ech_discovery: tls.uses_ech_discovery(),
        ech_query_server_name: tls.ech_query_server_name.as_deref().map(Arc::from),
        ech_config_list: ech_config_list.map(Arc::from),
    })
}

/// BoringSSL connector for DNS upstreams (DoT/DoH): caller-chosen ALPN,
/// webpki verification, the global Chrome fingerprint mode applies.
pub fn build_dns_connector(
    skip_cert_verify: bool,
    alpn_wire: &[u8],
) -> anyhow::Result<TlsConnector> {
    let chrome = chrome_mode();
    let key = ConnectorKey {
        reality: false,
        skip_verify: skip_cert_verify,
        pin: None,
        alpn: (!alpn_wire.is_empty()).then(|| alpn_wire.to_vec()),
        chrome,
    };
    let connector = shared_connector(key, || {
        let mut builder = base_builder(skip_cert_verify)?;
        if chrome {
            apply_chrome_ctx(&mut builder)?;
        }
        if !alpn_wire.is_empty() {
            builder.set_alpn_protos(alpn_wire)?;
        }
        Ok(builder.build())
    })?;
    Ok(TlsConnector {
        connector,
        chrome,
        alps: chrome && alpn_wire.windows(3).any(|proto| proto == b"\x02h2"),
        ech_config_list: None,
        reads: RecordReads::Buffered,
        ech_discovery: false,
        ech_query_server_name: None,
    })
}

/// ALPN wire offering HTTP/2 with HTTP/1.1 fallback (Chrome / Go-client
/// style: the server picks).
const PROBE_ALPN_WIRE: &[u8] = b"\x02h2\x08http/1.1";

/// Connector for urltest-style latency probes. Offers `h2,http/1.1` — the
/// probe dispatches on the negotiated protocol (HTTP/1.1 HEAD or a real H2
/// session), so h2-only and h2-preferring endpoints (gstatic & co.) work,
/// and in Chrome mode the offer matches the browser fingerprint anyway.
pub fn build_http_probe_connector(skip_cert_verify: bool) -> anyhow::Result<TlsConnector> {
    build_dns_connector(skip_cert_verify, PROBE_ALPN_WIRE)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod pin_tests;

#[cfg(test)]
mod batch_read_tests;

/// REALITY's TLS-1.3-only connector; authentication runs post-handshake in
/// `reality::verify_server_certificate`. Chrome mode configures the ctx-level
/// emulation fields. REALITY callers never restore a cached SSL session.
pub fn build_reality_connector(chrome: bool) -> anyhow::Result<SslConnector> {
    let key = ConnectorKey {
        reality: true,
        skip_verify: true,
        pin: None,
        alpn: None,
        chrome,
    };
    shared_connector(key, || {
        let mut builder = base_builder(true)?;
        builder.set_min_proto_version(Some(SslVersion::TLS1_3))?;
        if chrome {
            apply_chrome_ctx(&mut builder)?;
            builder.set_cipher_list(CHROME_CIPHER_LIST)?;
            builder.set_alpn_protos(CHROME_ALPN_WIRE)?;
            builder.enable_ocsp_stapling();
            builder.enable_signed_cert_timestamps();
        }
        Ok(builder.build())
    })
}
