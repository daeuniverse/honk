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
mod stream;

use async_trait::async_trait;
use hkdf::Hkdf;
use honk_config::node::Node;
use rand::Rng;
use sha1::Sha1;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::AsyncWriteExt;
use tokio::io::Interest;
use tokio::net::TcpStream;
use tracing::debug;

use super::addr;
use super::datagram as wire;
use super::packet::send_with_admission_check;
use super::{
    AsyncReadWrite, MultiTargetTransport, PacketOutbound, PacketTransport, PreparedUdpTransport,
    ProbeableOutbound, ProxyStream, SharedSourceOutbound, TcpOutbound, TunnelDialOptions,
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

    #[cfg(feature = "rprx")]
    pub(crate) fn new_vless(use_aes: bool, key: &[u8]) -> anyhow::Result<Self> {
        Self::new(
            if use_aes {
                "aes-256-gcm"
            } else {
                "chacha20-poly1305"
            },
            key,
        )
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
        let prologue = async {
            let stream: Box<dyn AsyncReadWrite> = if is_2022_method(method) {
                let method_2022 = Ss2022Method::new(method, password)?;
                Box::new(aead2022::dial_stream(server, method_2022, header).await?)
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
                stream::write_all_sealed(&mut server, &send_cipher, &mut send_nonce, &header)
                    .await?;
                server.flush().await?;

                let prologue = stream::LegacyPrologue {
                    conf,
                    master_key,
                    method: method.to_string(),
                };
                Box::new(stream::SsStream::new_legacy(
                    server,
                    send_cipher,
                    send_nonce,
                    prologue,
                ))
            };
            anyhow::Ok(stream)
        };
        let stream =
            crate::runtime::flow_observation::request_write(std::pin::pin!(prologue)).await?;
        Ok(ProxyStream {
            stream,
            target_addr: target,
            target_domain: target_domain.map(|s| s.to_string()),
        })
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
    ) -> anyhow::Result<PreparedUdpTransport<dyn MultiTargetTransport>> {
        let _ = speculative;
        // Nothing outside the transport owns its socket, so a losing
        // preparation closes it by dropping.
        let transport =
            Self::udp_transport(&runtime.node, target, target_domain, connect_timeout).await?;
        Ok(PreparedUdpTransport::ready(Arc::new(transport)))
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
    async fn udp_transport(
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<SsUdpTransport> {
        let config = node.shadowsocks().unwrap();
        let method = config.encryption.as_deref().unwrap_or("aes-128-gcm");
        let password = config.password.as_deref().unwrap_or("");
        let socks = addr::encode_address(target, target_domain)?;

        let crypto = if is_2022_method(method) {
            SsUdpCrypto::V2022(Box::new(Ss2022UdpSession::new(Ss2022Method::new(
                method, password,
            )?)?))
        } else {
            SsUdpCrypto::Legacy(LegacyUdpCrypto::new(method, password)?)
        };

        // Resolve the server address up front: the session socket is
        // connected, which also pins the reply peer.
        let lookup = format!("{}:{}", node.host(), node.port);
        let server_addr = tokio::time::timeout(connect_timeout, async {
            let resolution = crate::bootstrap::resolve(node.host());
            let (resolution, selection) =
                crate::runtime::flow_observation::observe_resolution(resolution).await;
            let ip = resolution?.into_iter().next().ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotFound, "no address for host")
            })?;
            if let Some(selection) = selection {
                selection.selected_ip(ip);
            }
            Ok::<_, std::io::Error>(SocketAddr::new(ip, node.port))
        })
        .await
        .map_err(|_| anyhow::anyhow!("Shadowsocks UDP: resolve {} timed out", lookup))??;

        // Server-facing socket (bypass-marked so eBPF does not re-route it).
        let bind_addr: SocketAddr = if server_addr.is_ipv4() {
            "0.0.0.0:0".parse().expect("hardcoded IPv4 bind address")
        } else {
            "[::]:0".parse().expect("hardcoded IPv6 bind address")
        };
        let outbound = crate::util::udp_marked_bind(bind_addr).await?;
        outbound.connect(server_addr).await?;
        crate::runtime::flow_observation::milestone(
            crate::runtime::flow_observation::Milestone::TransportReady,
        );
        debug!(
            "Shadowsocks UDP: session to {} for target {}",
            server_addr, target
        );
        Ok(SsUdpTransport {
            socket: outbound,
            crypto,
            recv_buf: parking_lot::Mutex::new(None),
            socks,
            target,
            target_domain: target_domain.map(Box::from),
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
struct SsUdpTransport {
    socket: tokio::net::UdpSocket,
    crypto: SsUdpCrypto,
    recv_buf: parking_lot::Mutex<Option<Vec<u8>>>,
    /// Pre-encoded address of the default `target`.
    socks: Vec<u8>,
    target: SocketAddr,
    target_domain: Option<Box<str>>,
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

impl SsUdpTransport {
    async fn send_sealed(
        &self,
        socks: &[u8],
        target_port: u16,
        data: &[u8],
        admitted: Option<&AtomicBool>,
    ) -> io::Result<()> {
        let mut buf = Vec::new();
        loop {
            self.socket.writable().await?;
            let result = self.socket.try_io(Interest::WRITABLE, || {
                buf.clear();
                self.crypto.seal(&mut buf, socks, target_port, data)?;
                wire::send(&self.socket, 1, |_| [&buf])
            });
            match result {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                r => {
                    r.map_err(crate::proxy::send_size_refusal)?;
                }
            }
            if let Some(admitted) = admitted {
                admitted.store(true, Ordering::Release);
            }
            return Ok(());
        }
    }

    async fn send(
        &self,
        target: SocketAddr,
        domain: Option<&str>,
        data: &[u8],
        admitted: Option<&AtomicBool>,
    ) -> std::io::Result<()> {
        let domain = addr::dialed_name(self.target_domain.as_deref(), domain);
        if target == self.target && domain == self.target_domain.as_deref() {
            return self
                .send_sealed(&self.socks, target.port(), data, admitted)
                .await;
        }
        let mut socks = [0u8; MAX_SOCKS_ADDR_LEN];
        let len = encode_socks_addr(target, domain, &mut socks)?;
        self.send_sealed(&socks[..len], target.port(), data, admitted)
            .await
    }

    fn decode(&self, wire: &mut [u8]) -> Option<(std::ops::Range<usize>, SocketAddr)> {
        let n = wire.len();
        let datagram = match self.crypto.open(wire) {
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
                addr::dialed_domain_peer(self.target_domain.as_deref(), self.target, name, port)?
            }
        };
        let end = n - aead2022::TAG_LEN;
        Some((end - datagram.payload.len()..end, peer))
    }
}

#[async_trait]
impl PacketTransport for SsUdpTransport {
    fn relay_addr(&self) -> SocketAddr {
        self.target
    }
    fn allows_full_cone_replies(&self) -> bool {
        true
    }
    fn send_timeout_is_congestion(&self) -> bool {
        true
    }

    async fn send_packet(&self, data: &[u8]) -> std::io::Result<()> {
        self.send_sealed(&self.socks, self.target.port(), data, None)
            .await
    }

    async fn recv_packet(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        loop {
            self.socket.readable().await?;
            let result = self.socket.try_io(Interest::READABLE, || {
                let mut scratch = self.recv_buf.lock();
                let small = buf.len() < UDP_PACKET_BUFFER_SIZE;
                let frame = if small {
                    scratch
                        .get_or_insert_with(|| vec![0; UDP_PACKET_BUFFER_SIZE])
                        .as_mut_slice()
                } else {
                    &mut *buf
                };
                let Some(n) = wire::recv_one(&self.socket, frame)? else {
                    return Ok(None);
                };
                let Some((range, peer)) = self.decode(&mut frame[..n]) else {
                    return Ok(None);
                };
                let n = range.len();
                if small {
                    if n > buf.len() {
                        return Ok(None);
                    }
                    buf[..n].copy_from_slice(&scratch.as_ref().unwrap()[range]);
                } else {
                    buf.copy_within(range, 0);
                }
                Ok(Some((n, peer)))
            });
            match result {
                Ok(Some(packet)) => return Ok(packet),
                Ok(None) => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            }
        }
    }
}

#[async_trait]
impl MultiTargetTransport for SsUdpTransport {
    async fn send_to(
        &self,
        target: SocketAddr,
        domain: Option<&str>,
        data: &[u8],
        _confirmed: bool,
        admitted: Option<&AtomicBool>,
    ) -> std::io::Result<()> {
        self.send(target, domain, data, admitted).await
    }

    async fn send_to_checked(
        &self,
        target: SocketAddr,
        domain: Option<&str>,
        data: &[u8],
        admitted: Option<&AtomicBool>,
        current: &(dyn Fn() -> bool + Send + Sync),
    ) -> std::io::Result<()> {
        let local_admitted = AtomicBool::new(false);
        let admitted = admitted.unwrap_or(&local_admitted);
        send_with_admission_check(
            self.send(target, domain, data, Some(admitted)),
            admitted,
            current,
        )
        .await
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

/// Batched chunk-decrypting reader: reads whatever is available into
/// `buf`, decrypts complete chunks in place, and compacts plaintext at the
/// front; returns `(plaintext_len, carry)` — the first `plaintext_len`
/// bytes of `buf` are ready for the client, and `carry` bytes after them
/// hold an incomplete chunk to prepend to the next batch.
///
/// `pending_len` carries the already-decrypted length of an incomplete
/// chunk across feeds: the length field is only ever decrypted once (the
/// nonce must advance exactly once per chunk part).
pub(crate) fn decrypt_chunks_in_place(
    cipher: &AeadCipher,
    nonce: &mut [u8],
    pending_len: &mut Option<u16>,
    buf: &mut [u8],
    total: usize,
    tag_len: usize,
) -> anyhow::Result<(usize, usize)> {
    let len_field = 2 + tag_len;
    let mut pos = 0;
    let mut out_len = 0;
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
        // Compact plaintext to the front (out_len < pos always holds, since
        // plaintext is shorter than ciphertext).
        buf.copy_within(pos + len_field..pos + len_field + len, out_len);
        out_len += len;
        pos = chunk_end;
    }
    // Move the unparsed remainder behind the plaintext.
    let carry = total - pos;
    if carry > 0 && pos != out_len {
        buf.copy_within(pos..total, out_len);
    }
    Ok((out_len, carry))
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

impl SsUdpCrypto {
    fn seal(
        &self,
        wire: &mut Vec<u8>,
        socks: &[u8],
        target_port: u16,
        payload: &[u8],
    ) -> io::Result<()> {
        match self {
            SsUdpCrypto::Legacy(c) => c.seal(wire, socks, payload),
            SsUdpCrypto::V2022(s) => s.seal_packet(wire, socks, target_port, payload),
        }
    }

    fn open<'a>(&self, packet: &'a mut [u8]) -> anyhow::Result<UdpDatagram<'a>> {
        match self {
            SsUdpCrypto::Legacy(c) => c.open(packet),
            SsUdpCrypto::V2022(s) => s.open_packet_at(packet, aead2022::unix_timestamp()),
        }
    }
}

#[cfg(test)]
mod tests;
