//! Shadowsocks AEAD outbound handler.
//!
//! Supports the standard AEAD ciphers (legacy, per shadowsocks.org/doc/aead.html):
//! - `aes-128-gcm`
//! - `aes-256-gcm`
//! - `chacha20-ietf-poly1305` (alias `chacha20-poly1305`)
//!
//! and the Shadowsocks 2022 methods (SIP022, implemented in
//! [`aead2022`]):
//! - `2022-blake3-aes-128-gcm`
//! - `2022-blake3-aes-256-gcm`
//! - `2022-blake3-chacha20-poly1305`
//!
//! The handler dials the Shadowsocks server, writes the salt + request
//! prologue, and returns the inline codec in [`stream::SsStream`].
//! Caller-driven reads and writes apply Shadowsocks record chunking directly.
//!
//! UDP is supported for both cipher families through `dial_udp_transport`:
//! datagrams are sealed/opened in place and exchanged over a connected
//! server-facing socket (legacy: per-packet salt + AEAD; 2022: session-based
//! separate-header construction). One transport serves every destination of a
//! client source ([`MultiTargetTransport`]) and returns the authenticated
//! address the server reports as the reply's source.
//!
//! References: <https://shadowsocks.org/doc/aead.html>,
//! <https://shadowsocks.org/doc/sip022.html>

mod aead2022;
mod chain;
pub(super) use chain::SsExit;
mod datagram;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod gro;
mod stream;

use crate::proxy::{PacketSend, PacketSlots, RecvUdpFuture, SendUdpFuture};
use async_trait::async_trait;
use hkdf::Hkdf;
use honk_config::node::Node;
use rand::Rng;
use sha1::Sha1;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::io::Interest;
use tokio::net::TcpStream;
use tracing::debug;

use super::addr;
use super::datagram as wire;
use super::{
    AsyncReadWrite, BufferedDuplex, MultiTargetTransport, PacketOutbound, PacketTransport,
    PreparedUdpTransport, ProbeableOutbound, ProxyStream, SharedSourceOutbound, TcpOutbound,
    TunnelDialOptions,
};
use aead2022::{Ss2022Method, Ss2022UdpSession};

pub(crate) const SS_SUBKEY_INFO: &[u8] = b"ss-subkey";
pub(crate) const CHUNK_MAX_LEN: usize = 0x3FFF; // 2^14 - 1
// The UDP wire-length bound includes address headers, padding, and AEAD tags.
const UDP_PACKET_BUFFER_SIZE: usize = u16::MAX as usize + 1;

/// Whether `method` names a Shadowsocks 2022 (SIP022) cipher.
pub(crate) fn is_2022_method(method: &str) -> bool {
    matches!(
        method.to_lowercase().as_str(),
        "2022-blake3-aes-128-gcm" | "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305"
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CipherKind {
    Aes128,
    Aes256,
    ChaCha,
}

impl CipherKind {
    fn parse(method: &str) -> anyhow::Result<Self> {
        match method.to_ascii_lowercase().as_str() {
            "aes-128-gcm" | "2022-blake3-aes-128-gcm" => Ok(Self::Aes128),
            "aes-256-gcm" | "2022-blake3-aes-256-gcm" => Ok(Self::Aes256),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" | "2022-blake3-chacha20-poly1305" => {
                Ok(Self::ChaCha)
            }
            _ => anyhow::bail!("unsupported Shadowsocks cipher: {}", method),
        }
    }

    fn key_len(self) -> usize {
        if self == Self::Aes128 { 16 } else { 32 }
    }

    fn keyed(self, key: &[u8]) -> anyhow::Result<AeadCipher> {
        use boring::aead::{AeadCtx, Algorithm};
        Ok(match self {
            Self::Aes128 => {
                AeadCipher::Aes128Gcm(AeadCtx::new_default_tag(&Algorithm::aes_128_gcm(), key)?)
            }
            Self::Aes256 => {
                AeadCipher::Aes256Gcm(AeadCtx::new_default_tag(&Algorithm::aes_256_gcm(), key)?)
            }
            Self::ChaCha => AeadCipher::ChaCha20Poly1305(AeadCtx::new_default_tag(
                &Algorithm::chacha20_poly1305(),
                key,
            )?),
        })
    }
}

/// Cipher configuration shared by all supported AEAD methods.
pub(crate) struct CipherConf {
    pub(crate) key_len: usize,
    pub(crate) salt_len: usize,
    pub(crate) nonce_len: usize,
    #[cfg(test)]
    pub(crate) tag_len: usize,
}

impl CipherConf {
    pub(crate) fn for_method(method: &str) -> anyhow::Result<Self> {
        let key_len = CipherKind::parse(method)?.key_len();
        Ok(Self {
            key_len,
            salt_len: key_len,
            nonce_len: 12,
            #[cfg(test)]
            tag_len: aead2022::TAG_LEN,
        })
    }
}

/// Owned AEAD cipher enum so we can avoid trait-object gymnastics.
///
/// AES-GCM and ChaCha20-Poly1305 go through **BoringSSL** (`AeadCtx`):
/// RustCrypto's `aes-gcm` measured 0.4–0.5 GB/s on AES-NI hardware vs
/// BoringSSL's 3.3–6.7 GB/s (benches/ss_aead.rs) — a 7–18× gap that made
/// SS2022 single-core-bound. Only XChaCha20-Poly1305 (no BoringSSL
/// equivalent) stays on RustCrypto.
pub(crate) enum AeadCipher {
    Aes128Gcm(boring::aead::AeadCtx),
    Aes256Gcm(boring::aead::AeadCtx),
    ChaCha20Poly1305(boring::aead::AeadCtx),
    XChaCha20Poly1305(Box<chacha20poly1305::XChaCha20Poly1305>),
}

/// Map a BoringSSL failure into the RustCrypto-shaped error callers use.
fn aead_err(_: boring::error::ErrorStack) -> aes_gcm::aead::Error {
    aes_gcm::aead::Error
}

impl AeadCipher {
    pub(crate) fn new(method: &str, key: &[u8]) -> anyhow::Result<Self> {
        CipherKind::parse(method)?.keyed(key)
    }

    /// XChaCha20-Poly1305 with a 24-byte nonce, used by the Shadowsocks 2022
    /// chacha UDP construction (keyed directly with the PSK).
    pub(crate) fn new_xchacha20(key: &[u8]) -> anyhow::Result<Self> {
        use aes_gcm::aead::KeyInit;
        Ok(AeadCipher::XChaCha20Poly1305(Box::new(
            chacha20poly1305::XChaCha20Poly1305::new_from_slice(key)?,
        )))
    }

    pub(crate) fn seal(
        &self,
        nonce: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, aes_gcm::aead::Error> {
        use aes_gcm::aead::Aead;
        match self {
            AeadCipher::Aes128Gcm(_)
            | AeadCipher::Aes256Gcm(_)
            | AeadCipher::ChaCha20Poly1305(_) => {
                let mut out = Vec::with_capacity(plaintext.len() + 16);
                self.seal_into(nonce, plaintext, &mut out)?;
                Ok(out)
            }
            AeadCipher::XChaCha20Poly1305(c) => {
                let nonce: &chacha20poly1305::XNonce =
                    nonce.try_into().map_err(|_| aes_gcm::aead::Error)?;
                c.encrypt(nonce, plaintext)
            }
        }
    }

    pub(crate) fn open(
        &self,
        nonce: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, aes_gcm::aead::Error> {
        use aes_gcm::aead::Aead;
        match self {
            AeadCipher::Aes128Gcm(_)
            | AeadCipher::Aes256Gcm(_)
            | AeadCipher::ChaCha20Poly1305(_) => {
                let mut buf = ciphertext.to_vec();
                let n = self.open_in_place(nonce, &mut buf)?;
                buf.truncate(n);
                Ok(buf)
            }
            AeadCipher::XChaCha20Poly1305(c) => {
                let nonce: &chacha20poly1305::XNonce =
                    nonce.try_into().map_err(|_| aes_gcm::aead::Error)?;
                c.decrypt(nonce, ciphertext)
            }
        }
    }

    /// Encrypt `plaintext`, appending ciphertext+tag to `out` (no allocation
    /// once `out` has capacity) — the hot-path batch form of [`Self::seal`].
    pub(crate) fn seal_into(
        &self,
        nonce: &[u8],
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), aes_gcm::aead::Error> {
        self.seal_with_aad_into(nonce, plaintext, b"", out)
    }

    pub(crate) fn seal_with_aad_into(
        &self,
        nonce: &[u8],
        plaintext: &[u8],
        aad: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), aes_gcm::aead::Error> {
        let start = out.len();
        out.extend_from_slice(plaintext);
        out.resize(out.len() + 16, 0);
        self.seal_in_place(nonce, &mut out[start..], aad)
    }

    fn seal_in_place(
        &self,
        nonce: &[u8],
        frame: &mut [u8],
        aad: &[u8],
    ) -> Result<(), aes_gcm::aead::Error> {
        let (body, tag) = frame.split_at_mut(frame.len() - 16);
        match self {
            Self::Aes128Gcm(c) | Self::Aes256Gcm(c) | Self::ChaCha20Poly1305(c) => {
                c.seal_in_place(nonce, body, tag, aad).map_err(aead_err)?;
            }
            Self::XChaCha20Poly1305(c) => {
                use aes_gcm::aead::AeadInOut;
                let nonce = nonce.try_into().map_err(|_| aes_gcm::aead::Error)?;
                tag.copy_from_slice(&c.encrypt_inout_detached(nonce, aad, body.into())?);
            }
        }
        Ok(())
    }

    /// Decrypt `buf` in place (ciphertext+tag → plaintext, tag stripped) and
    /// return the plaintext length — the hot-path form of [`Self::open`].
    pub(crate) fn open_in_place(
        &self,
        nonce: &[u8],
        buf: &mut [u8],
    ) -> Result<usize, aes_gcm::aead::Error> {
        self.open_with_aad_in_place(nonce, buf, b"")
    }

    pub(crate) fn open_with_aad_in_place(
        &self,
        nonce: &[u8],
        buf: &mut [u8],
        aad: &[u8],
    ) -> Result<usize, aes_gcm::aead::Error> {
        let tag_len = self.tag_len();
        if buf.len() < tag_len {
            return Err(aes_gcm::aead::Error);
        }
        let (ct, tag) = buf.split_at_mut(buf.len() - tag_len);
        match self {
            AeadCipher::Aes128Gcm(c)
            | AeadCipher::Aes256Gcm(c)
            | AeadCipher::ChaCha20Poly1305(c) => {
                c.open_in_place(nonce, ct, tag, aad).map_err(aead_err)?;
            }
            AeadCipher::XChaCha20Poly1305(c) => {
                use aes_gcm::aead::AeadInOut;
                let nonce: &chacha20poly1305::XNonce =
                    nonce.try_into().map_err(|_| aes_gcm::aead::Error)?;
                let tag: &chacha20poly1305::aead::Tag<chacha20poly1305::XChaCha20Poly1305> =
                    (&*tag).try_into().map_err(|_| aes_gcm::aead::Error)?;
                c.decrypt_inout_detached(
                    nonce,
                    aad,
                    aes_gcm::aead::inout::InOutBuf::from(&mut *ct),
                    tag,
                )?;
            }
        }
        Ok(buf.len() - tag_len)
    }

    fn tag_len(&self) -> usize {
        16
    }
}

impl fmt::Debug for AeadCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AeadCipher::Aes128Gcm(_) => f.write_str("Aes128Gcm"),
            AeadCipher::Aes256Gcm(_) => f.write_str("Aes256Gcm"),
            AeadCipher::ChaCha20Poly1305(_) => f.write_str("ChaCha20Poly1305"),
            AeadCipher::XChaCha20Poly1305(_) => f.write_str("XChaCha20Poly1305"),
        }
    }
}

/// Shadowsocks proxy handler.
#[derive(Debug, Default, Clone, Copy)]
pub struct ShadowsocksHandler;

pub(super) fn buffered_duplex(io: &mut dyn AsyncReadWrite) -> Option<&mut dyn BufferedDuplex> {
    let any = io.as_any_mut()?;
    if any.is::<stream::SsStream<TcpStream>>() {
        Some(any.downcast_mut::<stream::SsStream<TcpStream>>()?)
    } else {
        Some(any.downcast_mut::<stream::SsStream<Box<dyn AsyncReadWrite>>>()?)
    }
}

impl ShadowsocksHandler {
    pub fn new() -> Self {
        Self
    }

    /// Derive the master key from the password using OpenSSL's EVP_BytesToKey.
    pub(crate) fn master_key(password: &str, key_len: usize) -> Vec<u8> {
        use md5::{Digest, Md5};
        let mut key = Vec::with_capacity(key_len);
        let mut last = Vec::new();
        while key.len() < key_len {
            let mut h = Md5::new();
            h.update(&last);
            h.update(password.as_bytes());
            last = h.finalize().to_vec();
            key.extend_from_slice(&last);
        }
        key.truncate(key_len);
        key
    }

    /// Shared dial tail: run the cipher-family prologue on the connected
    /// server stream and return the inline codec stream (no relay task).
    async fn start_relay<T: stream::SsTransport>(
        &self,
        method: &str,
        password: &str,
        server: T,
        header: Vec<u8>,
        target: SocketAddr,
        target_domain: Option<&str>,
    ) -> anyhow::Result<ProxyStream> {
        let stream = if is_2022_method(method) {
            let method_2022 = Ss2022Method::new(method, password)?;
            aead2022::dial_stream(server, method_2022, header).await?
        } else {
            let conf = CipherConf::for_method(method)?;
            let master_key = Self::master_key(password, conf.key_len);
            let mut server = server;

            // Legacy prologue: send salt and the header chunk, then return.
            // The response salt is read from the read path (2022 parity) —
            // servers may delay it until the first target payload, so
            // reading it here would deadlock dial().
            let mut send_salt = vec![0u8; conf.salt_len];
            rand::rng().fill_bytes(&mut send_salt);
            let mut send_subkey = vec![0u8; conf.key_len];
            hkdf_sha1_derive(&master_key, &send_salt, &mut send_subkey);
            let send_cipher = AeadCipher::new(method, &send_subkey)?;
            server.write_all(&send_salt).await?;

            let mut send_nonce = vec![0u8; conf.nonce_len];
            stream::write_all_sealed(&mut server, &send_cipher, &mut send_nonce, &header).await?;
            server.flush().await?;

            let prologue = stream::LegacyPrologue {
                conf,
                master_key,
                method: method.to_string(),
            };
            stream::SsStream::new_legacy(server, send_cipher, send_nonce, prologue)
        };
        crate::runtime::flow_observation::milestone(
            crate::runtime::flow_observation::Milestone::TargetRequestSent,
        );
        Ok(ProxyStream::new(Box::new(stream), target, target_domain))
    }
}

#[async_trait]
impl TcpOutbound for ShadowsocksHandler {
    async fn dial(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<ProxyStream> {
        let config = node.shadowsocks().unwrap();
        let method = config.encryption.as_deref().unwrap_or("aes-128-gcm");
        let password = config.password.as_deref().unwrap_or("");
        // Validate the cipher/key material up front so dial fails fast.
        if is_2022_method(method) {
            Ss2022Method::new(method, password)?;
        } else {
            CipherConf::for_method(method)?;
        }

        let addr = format!("{}:{}", node.host(), node.port);
        debug!("Shadowsocks: connecting to {} for target {}", addr, target);
        let server = crate::util::connect_proxy(&addr, connect_timeout).await?;

        let header = addr::encode_address(target, target_domain)?;
        crate::runtime::flow_observation::milestone(
            crate::runtime::flow_observation::Milestone::TransportReady,
        );
        self.start_relay(method, password, server, header, target, target_domain)
            .await
    }

    async fn dial_with_tcp(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        server: TcpStream,
        _connect_timeout: std::time::Duration,
    ) -> anyhow::Result<ProxyStream> {
        let config = node.shadowsocks().unwrap();
        let method = config.encryption.as_deref().unwrap_or("aes-128-gcm");
        let password = config.password.as_deref().unwrap_or("");
        let header = addr::encode_address(target, target_domain)?;
        crate::runtime::flow_observation::milestone(
            crate::runtime::flow_observation::Milestone::TransportReady,
        );
        self.start_relay(method, password, server, header, target, target_domain)
            .await
    }

    async fn dial_over(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        carrier: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        target_domain: Option<&str>,
        _options: TunnelDialOptions,
    ) -> anyhow::Result<ProxyStream> {
        let config = runtime.node.shadowsocks().unwrap();
        let method = config.encryption.as_deref().unwrap_or("aes-128-gcm");
        let password = config.password.as_deref().unwrap_or("");
        let header = addr::encode_address(target, target_domain)?;
        self.start_relay(method, password, carrier, header, target, target_domain)
            .await
    }
}

#[async_trait]
impl SharedSourceOutbound for ShadowsocksHandler {
    async fn prepare_shared_source(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
        speculative: bool,
        _context: crate::proxy::SharedSourceContext,
    ) -> anyhow::Result<PreparedUdpTransport<dyn MultiTargetTransport>> {
        let _ = speculative;
        // Nothing outside the transport owns its socket, so a losing
        // preparation closes it by dropping.
        let transport =
            Self::udp_transport(&runtime.node, target, target_domain, connect_timeout).await?;
        let transport = Arc::new(transport);
        #[cfg(test)]
        tests::native::observe_preparation(&transport);
        Ok(PreparedUdpTransport::ready(transport))
    }
}

#[async_trait]
impl PacketOutbound for ShadowsocksHandler {
    async fn dial_udp_transport(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<Arc<dyn PacketTransport>> {
        Ok(Arc::new(
            Self::udp_transport(node, target, target_domain, connect_timeout).await?,
        ))
    }
}

#[async_trait]
impl ProbeableOutbound for ShadowsocksHandler {}

impl ShadowsocksHandler {
    pub(super) async fn udp_transport(
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<SsUdpTransport> {
        let socks = addr::encode_address(target, target_domain)?;
        let crypto = SsUdpCrypto::new(node)?;

        // Resolve the server address up front: the session socket is
        // connected, which also pins the reply peer.
        let epoch = crate::util::current_network_epoch();
        let lookup = format!("{}:{}", node.host(), node.port);
        let (ips, selection) = tokio::time::timeout(
            connect_timeout,
            crate::runtime::flow_observation::observe_resolution(crate::bootstrap::resolve(
                node.host(),
            )),
        )
        .await
        .map_err(|_| anyhow::anyhow!("Shadowsocks UDP: resolve {} timed out", lookup))?;
        let ips = ips?;
        epoch.check()?;

        // Server-facing socket (bypass-marked so eBPF does not re-route it).
        let mut last = None;
        let (outbound, server_addr) = 'connect: {
            for ip in ips {
                let addr = SocketAddr::new(ip, node.port);
                let sock = match crate::util::udp_bind_tokio_for_peer(addr, epoch).await {
                    Ok(sock) => sock,
                    Err(e) if crate::fault::is_local_refusal(&e) => return Err(e.into()),
                    Err(e) => {
                        last = Some(e);
                        continue;
                    }
                };
                match sock.connect(addr).await {
                    Ok(()) => {
                        epoch.check()?;
                        if let Some(s) = selection {
                            s.selected_ip(ip);
                        }
                        break 'connect (sock, addr);
                    }
                    Err(e) => {
                        epoch.check()?;
                        last = Some(crate::socket_error::PhysicalSocketError::annotate(ip, e));
                    }
                }
            }
            epoch.check()?;
            return Err(last
                .unwrap_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no address"))
                .into());
        };
        crate::runtime::flow_observation::milestone(
            crate::runtime::flow_observation::Milestone::TransportReady,
        );
        debug!(
            "Shadowsocks UDP: session to {} for target {}",
            server_addr, target
        );
        Ok(SsUdpTransport {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            gro: Default::default(),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            gso_refused: Default::default(),
            socket: outbound,
            crypto,
            recv_buf: Default::default(),
            socks,
            target,
            target_domain: target_domain.map(Box::from),
            reply_ports: Default::default(),
            server_addr,
        })
    }
}

/// Framed Shadowsocks UDP transport: datagrams are sealed/opened in place
/// and go straight over the connected server-facing socket. One transport
/// carries every destination of a client source: the crypto state (legacy
/// salts, SS2022 session id, packet counter and server replay windows) is
/// shared, and the outer socket stays pinned to the server while the
/// authenticated inner address names the real remote peer.
pub(super) struct SsUdpTransport {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    gro: gro::Receiver,
    #[cfg(any(target_os = "linux", target_os = "android"))]
    gso_refused: std::sync::atomic::AtomicBool,
    socket: tokio::net::UdpSocket,
    crypto: SsUdpCrypto,
    recv_buf: tokio::sync::Mutex<Option<Box<[u8]>>>,
    /// Pre-encoded address of the default `target`.
    socks: Vec<u8>,
    target: SocketAddr,
    target_domain: Option<Box<str>>,
    reply_ports: addr::ReplyPorts,
    server_addr: SocketAddr,
}

impl fmt::Debug for SsUdpTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SsUdpTransport")
            .field("target", &self.target)
            .finish()
    }
}

/// Longest SOCKS address: ATYP, length, 255-byte domain, port.
const MAX_SOCKS_ADDR_LEN: usize = 1 + 1 + u8::MAX as usize + 2;

/// Encode `target` (or its dialed `domain`) into `out`, returning the length.
fn encode_socks_addr(
    target: SocketAddr,
    domain: Option<&str>,
    out: &mut [u8; MAX_SOCKS_ADDR_LEN],
) -> std::io::Result<usize> {
    let port = target.port().to_be_bytes();
    let len = match (domain, target) {
        (Some(domain), _) => {
            if domain.is_empty() || domain.len() > u8::MAX as usize {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "proxy target domain must contain 1..=255 bytes",
                ));
            }
            out[0] = addr::ATYP_DOMAIN;
            out[1] = domain.len() as u8;
            out[2..2 + domain.len()].copy_from_slice(domain.as_bytes());
            out[2 + domain.len()..4 + domain.len()].copy_from_slice(&port);
            4 + domain.len()
        }
        (None, SocketAddr::V4(v4)) => {
            out[0] = addr::ATYP_IPV4;
            out[1..5].copy_from_slice(&v4.ip().octets());
            out[5..7].copy_from_slice(&port);
            7
        }
        (None, SocketAddr::V6(v6)) => {
            out[0] = addr::ATYP_IPV6;
            out[1..17].copy_from_slice(&v6.ip().octets());
            out[17..19].copy_from_slice(&port);
            19
        }
    };
    Ok(len)
}

impl SsUdpCrypto {
    fn new(node: &Node) -> anyhow::Result<Self> {
        let config = node.shadowsocks().unwrap();
        let method = config.encryption.as_deref().unwrap_or("aes-128-gcm");
        let password = config.password.as_deref().unwrap_or("");

        Ok(if is_2022_method(method) {
            SsUdpCrypto::V2022(Box::new(Ss2022UdpSession::new(Ss2022Method::new(
                method, password,
            )?)?))
        } else {
            SsUdpCrypto::Legacy(LegacyUdpCrypto::new(method, password)?)
        })
    }

    fn overhead(&self) -> usize {
        let header = match self {
            Self::Legacy(c) => c.master_key.len(),
            Self::V2022(s) => s.header_len(),
        };
        header + aead2022::TAG_LEN
    }

    fn decoder<'a>(
        &'a self,
        target: SocketAddr,
        domain: Option<&'a str>,
        ports: &'a addr::ReplyPorts,
    ) -> impl FnMut(&mut [u8]) -> Option<(std::ops::Range<usize>, SocketAddr)> + 'a {
        let mut batch = match self {
            SsUdpCrypto::V2022(session) => Some(session.rx_batch()),
            SsUdpCrypto::Legacy(_) => None,
        };
        move |wire| {
            let n = wire.len();
            let result = match (self, &mut batch) {
                (_, Some(open)) => open(wire),
                (SsUdpCrypto::Legacy(c), None) => c.open(wire),
                _ => unreachable!(),
            };
            let datagram = match result {
                Ok(d) => d,
                Err(e) => {
                    debug!(length = n, error = %e, "dropping invalid Shadowsocks UDP datagram");
                    return None;
                }
            };
            // Syntactically valid addresses have already spent their authenticated replay ID.
            let peer = match datagram.peer {
                addr::WireAddr::Ip(SocketAddr::V6(v6)) if v6.ip().to_ipv4_mapped().is_some() => {
                    SocketAddr::new(v6.ip().to_canonical(), v6.port())
                }
                addr::WireAddr::Ip(peer) => peer,
                addr::WireAddr::Domain(name, port) => {
                    ports.bind(domain).peer(target, name, port)?
                }
            };
            let end = n - aead2022::TAG_LEN;
            Some((end - datagram.payload.len()..end, peer))
        }
    }
}

impl SsUdpTransport {
    fn decoder(
        &self,
    ) -> impl FnMut(&mut [u8]) -> Option<(std::ops::Range<usize>, SocketAddr)> + '_ {
        self.crypto.decoder(
            self.target,
            self.target_domain.as_deref(),
            &self.reply_ports,
        )
    }
}

impl PacketTransport for SsUdpTransport {
    fn multi_target(&self) -> Option<&dyn crate::proxy::MultiTargetTransport> {
        Some(self)
    }
    fn max_payload_size(&self) -> u16 {
        65_507usize.saturating_sub(self.crypto.overhead() + self.socks.len()) as u16
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn continue_receive_burst(&self) -> bool {
        self.gro.take_full() || self.receive_backlog()
    }

    fn receive_backlog(&self) -> bool {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if self.gro.pending() {
            return true;
        }
        wire::backlog(&self.socket)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn receive_batch_width(
        &self,
        funded: usize,
        credit: &Arc<honk_io::udp::BufferCharge>,
    ) -> usize {
        if funded == honk_io::udp::MAX_RECEIVE {
            self.gro.promote(&self.socket);
        }
        if funded > 1 && self.gro.enable(&self.socket) {
            self.gro.retain(funded, credit);
            funded / 2
        } else {
            funded
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn release_receive_batch(&self) -> bool {
        self.gro.release()
    }
    fn relay_addr(&self) -> SocketAddr {
        self.target
    }
    fn allows_full_cone_replies(&self) -> bool {
        true
    }
    fn send_timeout_is_congestion(&self) -> bool {
        true
    }

    fn start_send<'a>(&'a self, send: PacketSend<'a>) -> SendUdpFuture<'a> {
        if send.current.is_some() && send.destination.is_none() {
            return SendUdpFuture::Rejected(crate::proxy::PacketRejection::Policy);
        }
        let (target, domain) = send.target(self.target, self.target_domain.as_deref());
        SendUdpFuture::Atomic(self, target, domain, send)
    }

    fn receive<'a>(&'a self, slots: PacketSlots<'a>) -> RecvUdpFuture<'a> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        self.gro.record_batch(false);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if self.gro.active()
            || (matches!(&slots, PacketSlots::Batch(b) if b.len() > 1)
                && self.gro.enable(&self.socket))
        {
            return self.gro.receive(self, slots);
        }
        if let PacketSlots::Batch(slots) = slots {
            return RecvUdpFuture::new(std::future::poll_fn(move |cx| {
                if slots.is_empty() {
                    return std::task::Poll::Ready(Err(io::ErrorKind::InvalidInput.into()));
                }
                wire::poll_readable(&self.socket, cx, &|_| Ok(()), || {
                    let mut decode = self.decoder();
                    wire::receive(&self.socket, slots, |packet| Ok(decode(packet))).map(|n| {
                        #[cfg(any(target_os = "linux", target_os = "android"))]
                        self.gro.record_batch(n == slots.len());
                        (n, None)
                    })
                })
            }));
        }
        wire::receive_packets(
            &self.socket,
            &self.recv_buf,
            slots,
            |_| Ok(()),
            |wire| Ok(self.decoder()(wire)),
            || Ok(()),
        )
    }
}

impl MultiTargetTransport for SsUdpTransport {
    fn enable_dialed_domain_reply_ports(&self) {
        self.reply_ports.enable();
    }

    fn atomic_datagrams(&self) -> Option<&dyn super::AtomicDatagrams> {
        Some(self)
    }

    fn carrier_addr(&self) -> Option<SocketAddr> {
        Some(self.server_addr)
    }
}

/// Steady-state relay read batch (64KB = 4 chunks): batched seal/decrypt
/// without the per-connection memory cost of the old 256KB draft — see
/// stream.rs for why it is not larger.
pub(crate) const RELAY_BATCH: usize = 64 * 1024;

/// Seal `payload` as Shadowsocks chunks into `out` (cleared first). One
/// allocation-free pass in steady state.
pub(crate) fn seal_chunks_into(
    cipher: &AeadCipher,
    nonce: &mut [u8],
    payload: &[u8],
    out: &mut Vec<u8>,
) -> anyhow::Result<()> {
    out.clear();
    let mut offset = 0;
    while offset < payload.len() {
        let end = (offset + CHUNK_MAX_LEN).min(payload.len());
        let chunk = &payload[offset..end];
        let len = (chunk.len() as u16).to_be_bytes();
        cipher
            .seal_into(nonce, &len, out)
            .map_err(|e| anyhow::anyhow!("encrypt length failed: {:?}", e))?;
        increment_nonce(nonce);
        cipher
            .seal_into(nonce, chunk, out)
            .map_err(|e| anyhow::anyhow!("encrypt payload failed: {:?}", e))?;
        increment_nonce(nonce);
        offset = end;
    }
    Ok(())
}

#[cfg(test)]
thread_local! { static CARRY_BYTES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }

// A caller's ReadBuf can publish only a prefix. Staging can serve the first
// authenticated payload at its wire offset. In both layouts the tail stays put.
fn decrypt_batch<const STAGED: bool>(
    cipher: &AeadCipher,
    nonce: &mut [u8],
    pending_len: &mut Option<u16>,
    buf: &mut [u8],
    tag_len: usize,
) -> anyhow::Result<(usize, usize, usize, usize)> {
    let total = buf.len();
    let len_field = 2 + tag_len;
    let mut pos = 0;
    let (mut plain_start, mut plain_end) = (0, 0);
    loop {
        let len = match *pending_len {
            Some(len) => len as usize,
            None => {
                if pos + len_field > total {
                    break; // no complete length field yet
                }
                cipher
                    .open_in_place(nonce, &mut buf[pos..pos + len_field])
                    .map_err(|e| anyhow::anyhow!("decrypt length failed: {:?}", e))?;
                increment_nonce(nonce);
                let len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
                *pending_len = Some(len as u16);
                len
            }
        };
        let chunk_end = pos + len_field + len + tag_len;
        if chunk_end > total {
            break; // incomplete chunk: wait for more data (len kept pending)
        }
        cipher
            .open_in_place(nonce, &mut buf[pos + len_field..chunk_end])
            .map_err(|e| anyhow::anyhow!("decrypt payload failed: {:?}", e))?;
        increment_nonce(nonce);
        *pending_len = None;
        if len != 0 {
            let start = pos + len_field;
            if STAGED && plain_end == 0 {
                plain_start = start;
                plain_end = start;
            } else {
                buf.copy_within(start..start + len, plain_end);
                #[cfg(test)]
                if STAGED {
                    tests::PLAIN_COMPACTION.set(tests::PLAIN_COMPACTION.get() + len);
                }
            }
            plain_end += len;
        }
        pos = chunk_end;
    }
    Ok((plain_start, plain_end, pos, total - pos))
}

/// Derive a per-session subkey with HKDF-SHA1.
pub(crate) fn hkdf_sha1_derive(master_key: &[u8], salt: &[u8], okm: &mut [u8]) {
    let hk = Hkdf::<Sha1>::new(Some(salt), master_key);
    hk.expand(SS_SUBKEY_INFO, okm)
        .expect("valid HKDF output length");
}

/// Increment a nonce treating it as a little-endian counter.
pub(crate) fn increment_nonce(nonce: &mut [u8]) {
    for byte in nonce.iter_mut() {
        if *byte == 0xFF {
            *byte = 0;
        } else {
            *byte += 1;
            break;
        }
    }
}

/// Legacy AEAD UDP encapsulation: `salt | AEAD(subkey)(addr | payload)`
/// with a fresh random salt and an all-zero nonce per datagram.
struct LegacyUdpCrypto {
    kind: CipherKind,
    master_key: Vec<u8>,
}

fn reserve_frame(wire: &mut Vec<u8>, overhead: usize, payload: usize) -> io::Result<()> {
    let len = overhead
        .checked_add(payload)
        .filter(|n| *n < UDP_PACKET_BUFFER_SIZE)
        .and_then(|n| wire.len().checked_add(n))
        .filter(|n| *n <= UDP_PACKET_BUFFER_SIZE)
        .ok_or(crate::proxy::PacketRejection::InvalidSize)?;
    if len > wire.capacity() {
        wire.reserve_exact(len.next_power_of_two() - wire.len());
    }
    Ok(())
}

impl LegacyUdpCrypto {
    fn new(method: &str, password: &str) -> anyhow::Result<Self> {
        let kind = CipherKind::parse(method)?;
        Ok(Self {
            kind,
            master_key: ShadowsocksHandler::master_key(password, kind.key_len()),
        })
    }

    fn packet_cipher(&self, salt: &[u8]) -> anyhow::Result<AeadCipher> {
        let mut key = [0; 32];
        let key = &mut key[..self.master_key.len()];
        hkdf_sha1_derive(&self.master_key, salt, key);
        self.kind.keyed(key)
    }

    fn seal(&self, wire: &mut Vec<u8>, socks: &[u8], payload: &[u8]) -> io::Result<()> {
        let salt_len = self.master_key.len();
        reserve_frame(
            wire,
            salt_len + socks.len() + aead2022::TAG_LEN,
            payload.len(),
        )?;
        let start = wire.len();
        wire.resize(start + salt_len, 0);
        let salt = &mut wire[start..];
        rand::rng().fill_bytes(salt);
        let cipher = self.packet_cipher(salt).map_err(io::Error::other)?;
        let body = wire.len();
        wire.extend_from_slice(socks);
        wire.extend_from_slice(payload);
        wire.resize(wire.len() + aead2022::TAG_LEN, 0);
        cipher
            .seal_in_place(&[0; 12], &mut wire[body..], &[])
            .map_err(io::Error::other)
    }

    fn open<'a>(&self, wire: &'a mut [u8]) -> anyhow::Result<UdpDatagram<'a>> {
        anyhow::ensure!(
            wire.len() >= self.master_key.len() + aead2022::TAG_LEN,
            "UDP packet too short"
        );
        let (salt, body) = wire.split_at_mut(self.master_key.len());
        let len = self.packet_cipher(salt)?.open_in_place(&[0; 12], body)?;
        UdpDatagram::parse(&body[..len])
    }
}

struct UdpDatagram<'a> {
    peer: addr::WireAddr<'a>,
    payload: &'a [u8],
}

impl<'a> UdpDatagram<'a> {
    fn parse(mut body: &'a [u8]) -> anyhow::Result<Self> {
        let peer = addr::WireAddr::decode(&mut body, addr::ATYP_SOCKS5)?;
        Ok(Self {
            peer,
            payload: body,
        })
    }
}

/// UDP encapsulation for the two Shadowsocks cipher families.
enum SsUdpCrypto {
    Legacy(LegacyUdpCrypto),
    V2022(Box<Ss2022UdpSession>),
}

#[cfg(test)]
pub(crate) use tests::decrypt_chunks_in_place;
#[cfg(test)]
mod tests;
