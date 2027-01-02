//! VMess AEAD outbound handler (alterId = 0).

mod uot;

use super::transport::relay_upload;
use super::uot::stream::FrameBudget;
use crate::runtime::flow_observation;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use async_trait::async_trait;
use futures_util::task::{ArcWake, AtomicWaker, waker_ref};
use honk_config::node::Node;
use md5::{Digest, Md5};
use rand::Rng;
use rand::RngExt;
use sha2::Sha256;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll, ready};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use super::addr::{self, SocksAddr};
/// V2Ray numbering used by VMess.
pub(crate) const ATYP_VMESS: addr::AtypScheme = addr::AtypScheme {
    ipv4: 0x01,
    domain: 0x02,
    ipv6: 0x03,
};

use super::{
    AsyncReadWrite, ProbeableOutbound, ProxyStream, TcpOutbound, TunnelDialOptions,
    WarmRequirement, WarmableOutbound,
};

/// VMess protocol version byte.
const VMESS_VERSION: u8 = 0x01;
/// Request options: ChunkStream | ChunkMasking — what Xray's outbound sets
/// for AES-128-GCM security (`proxy/vmess/outbound/outbound.go`).
const REQUEST_OPTION: u8 = 0x01 | 0x04;
/// Security nibble: AES-128-GCM (`SecurityType_AES128_GCM`, what "auto"
/// resolves to on any AES-capable host).
const SECURITY_AES128_GCM: u8 = 0x03;
/// Request command: TCP.
const CMD_TCP: u8 = 0x01;
/// Suffix for cmd_key derivation (`vmess.Account.ID.CmdKey`).
const CMD_KEY_SUFFIX: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
/// Seed of the chained KDF (`aead/kdf.go` KDFSaltConstVMessAEADKDF).
const KDF_SALT_SEED: &[u8] = b"VMess AEAD KDF";
const KDF_SALT_AUTH_ID: &[u8] = b"AES Auth ID Encryption";
const KDF_SALT_HEADER_LEN_KEY: &[u8] = b"VMess Header AEAD Key_Length";
const KDF_SALT_HEADER_LEN_IV: &[u8] = b"VMess Header AEAD Nonce_Length";
const KDF_SALT_HEADER_KEY: &[u8] = b"VMess Header AEAD Key";
const KDF_SALT_HEADER_IV: &[u8] = b"VMess Header AEAD Nonce";
const KDF_SALT_RESP_LEN_KEY: &[u8] = b"AEAD Resp Header Len Key";
const KDF_SALT_RESP_LEN_IV: &[u8] = b"AEAD Resp Header Len IV";
const KDF_SALT_RESP_KEY: &[u8] = b"AEAD Resp Header Key";
const KDF_SALT_RESP_IV: &[u8] = b"AEAD Resp Header IV";
/// AES-GCM tag length in bytes.
const GCM_TAG_LEN: usize = 16;
/// Maximum plaintext per body chunk (Xray `buf.Size` - tag - size field,
/// no global padding).
const CHUNK_MAX_LEN: usize = 16384 - GCM_TAG_LEN - 2;

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    use hmac::Mac;
    let mut mac = <hmac::Hmac<Sha256>>::new_from_slice(key).expect("HMAC key length is free");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

/// HMAC block pads for a key that fits the 64-byte block (every KDF path
/// element does, so the >64-byte pre-hash branch never applies).
fn hmac_pads(key: &[u8]) -> ([u8; 64], [u8; 64]) {
    debug_assert!(key.len() <= 64);
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for (i, &b) in key.iter().enumerate() {
        ipad[i] ^= b;
        opad[i] ^= b;
    }
    (ipad, opad)
}

/// The chained hash of `aead/kdf.go`: `chain[0]` is the innermost HMAC key
/// (the salt seed); each further element wraps the previous hash as an HMAC
/// whose "hash function" is the previous level — `H_k(m) = H_{k-1}(opad_k
/// || H_{k-1}(ipad_k || m))`. Verified byte-identical to both Xray-core's
/// `KDF` and sing-vmess's `KDF` against their Go sources.
fn chain_hash(chain: &[&[u8]], msg: &[u8]) -> [u8; 32] {
    if let &[seed] = chain {
        return hmac_sha256(seed, msg);
    }
    let (rest, last) = chain.split_at(chain.len() - 1);
    let (ipad, opad) = hmac_pads(last[0]);
    let mut inner = Vec::with_capacity(64 + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let inner = chain_hash(rest, &inner);
    let mut outer = Vec::with_capacity(64 + 32);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner);
    chain_hash(rest, &outer)
}

fn kdf(key: &[u8], salt: &[u8], extra: &[&[u8]]) -> [u8; 32] {
    let mut chain: Vec<&[u8]> = Vec::with_capacity(2 + extra.len());
    chain.push(KDF_SALT_SEED);
    chain.push(salt);
    chain.extend_from_slice(extra);
    chain_hash(&chain, key)
}

fn kdf16(key: &[u8], salt: &[u8], extra: &[&[u8]]) -> [u8; 16] {
    kdf(key, salt, extra)[..16]
        .try_into()
        .expect("slice length")
}

fn kdf12(key: &[u8], salt: &[u8], extra: &[&[u8]]) -> [u8; 12] {
    kdf(key, salt, extra)[..12]
        .try_into()
        .expect("slice length")
}

/// CRC-32 IEEE (gzip polynomial), used by the auth ID
/// (`crc32.ChecksumIEEE` in `aead/authid.go`).
fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// FNV-1a 32 (`hash/fnv` in `EncodeRequestHeader`; Go's `Sum` appends
/// big-endian).
fn fnv1a32(data: &[u8]) -> u32 {
    let mut h = 0x811C_9DC5u32;
    for &b in data {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// VMess AEAD proxy handler.
#[derive(Debug, Default, Clone, Copy)]
pub struct VmessHandler;

/// Per-connection session material (`encoding.NewClientSession`).
struct Session {
    req_key: [u8; 16],
    req_iv: [u8; 16],
    resp_key: [u8; 16],
    resp_iv: [u8; 16],
    resp_header: u8,
    ambiguous_header_io: bool,
}

impl Session {
    fn new(ambiguous_header_io: bool) -> Self {
        let mut rng = rand::rng();
        let mut req_key = [0u8; 16];
        let mut req_iv = [0u8; 16];
        rng.fill_bytes(&mut req_key);
        rng.fill_bytes(&mut req_iv);
        // Response body keys derive from the request keys
        // (encoding/client.go NewClientSession).
        let resp_key: [u8; 16] = Sha256::digest(req_key)[..16]
            .try_into()
            .expect("sha256 > 16");
        let resp_iv: [u8; 16] = Sha256::digest(req_iv)[..16]
            .try_into()
            .expect("sha256 > 16");
        Self {
            req_key,
            req_iv,
            resp_key,
            resp_iv,
            resp_header: rng.random(),
            ambiguous_header_io,
        }
    }
}

#[derive(PartialEq)]
enum Upload {
    Header(Vec<u8>),
    Body,
    Collecting,
    Terminator,
    Verify,
    Done,
}

enum Response {
    HeaderLen,
    Header(usize),
    Size,
    Chunk(usize),
    Eof,
}

#[derive(Default)]
struct SharedWake([AtomicWaker; 2]);

impl ArcWake for SharedWake {
    fn wake_by_ref(this: &Arc<Self>) {
        for waiter in &this.0 {
            waiter.wake();
        }
    }
}

struct VmessStream {
    server: Box<dyn AsyncReadWrite>,
    observer: Option<flow_observation::FlowObserver>,
    peer_end: Option<relay_upload::WsPeerEnd>,
    budget: Option<Arc<FrameBudget>>,
    session: Session,
    request: BodyChunks,
    upload: Upload,
    waiters: Option<Arc<SharedWake>>,
    wire: Vec<u8>,
    sent: usize,
    marked: bool,
    /// Remaining declared frame bytes, including any partially collected chunk.
    left: usize,
    response: BodyChunks,
    stage: Response,
    complete_header: bool,
    // Authenticated bytes precede an optional partial wire record. Only WS
    // close verification ever needs to hold more than one plaintext chunk.
    recv: Vec<u8>,
    received: usize,
    plain: std::ops::Range<usize>,
    failure: Option<(io::ErrorKind, crate::SharedError)>,
}

impl std::fmt::Debug for VmessStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmessStream").finish_non_exhaustive()
    }
}

impl VmessStream {
    fn start(
        server: Box<dyn AsyncReadWrite>,
        header: Vec<u8>,
        session: Session,
    ) -> anyhow::Result<Self> {
        Self::new(server, (header, session), None)
    }

    fn new(
        server: Box<dyn AsyncReadWrite>,
        (wire, session): (Vec<u8>, Session),
        budget: Option<Arc<FrameBudget>>,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            peer_end: relay_upload::WsPeerEnd::for_stream(server.as_ref()),
            observer: if budget.is_none() {
                flow_observation::current()
            } else {
                None
            },
            request: BodyChunks::new(&session.req_key, &session.req_iv)?,
            response: BodyChunks::new(&session.resp_key, &session.resp_iv)?,
            server,
            session,
            budget,
            wire: Vec::new(),
            upload: Upload::Header(wire),
            waiters: None,
            sent: 0,
            marked: false,
            left: 0,
            stage: Response::HeaderLen,
            complete_header: false,
            recv: Vec::new(),
            received: 0,
            plain: 0..0,
            failure: None,
        })
    }

    fn fail(&mut self, err: anyhow::Error) -> io::Error {
        let kind = err
            .chain()
            .find_map(|e| e.downcast_ref::<io::Error>())
            .map_or(io::ErrorKind::InvalidData, io::Error::kind);
        let cause = crate::SharedError::new(err);
        self.failure = Some((kind, cause.clone()));
        if let Some(waiters) = self.waiters.take() {
            SharedWake::wake_by_ref(&waiters);
        }
        self.wire = Vec::new();
        self.received = 0;
        self.recv.truncate(self.plain.end);
        if self.plain.is_empty() {
            self.recv = Vec::new();
        }
        io::Error::new(kind, cause)
    }

    fn drain(&mut self, cx: &mut Context<'_>, flush: bool) -> Poll<io::Result<()>> {
        let result = relay_upload::drive(self.marked, || {
            let wire = match &self.upload {
                Upload::Header(header) => header,
                _ => &self.wire,
            };
            while self.sent < wire.len() {
                let n = ready!(Pin::new(&mut self.server).poll_write(cx, &wire[self.sent..]))?;
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                self.sent += n;
            }
            if flush || self.marked {
                // Keep sent for WS omission proof across a pending flush.
                self.wire = Vec::new();
                ready!(Pin::new(&mut self.server).poll_flush(cx))?;
            }
            self.wire.clear();
            self.sent = 0;
            self.marked = false;
            Poll::Ready(Ok(()))
        });
        // Header I/O already runs under the shared waker, not the writer's.
        if result.is_pending() && !matches!(self.upload, Upload::Header(_)) {
            self.waiters.get_or_insert_default().0[0].register(cx.waker());
        }
        result
    }

    // The carrier may retain only the last waker. Register both halves before
    // polling shared I/O so cancelling the last poller cannot strand its peer.
    fn poll_shared(&mut self, cx: &mut Context<'_>, reading: bool) -> Poll<io::Result<()>> {
        if let Some((kind, cause)) = &self.failure {
            return Poll::Ready(Err(io::Error::new(*kind, cause.clone())));
        }
        if !matches!(self.upload, Upload::Header(_) | Upload::Verify) {
            return Poll::Ready(Ok(()));
        }
        let waiters = self.waiters.take().unwrap_or_default();
        waiters.0[reading as usize].register(cx.waker());
        let waker = waker_ref(&waiters);
        let cx = &mut Context::from_waker(&waker);
        let result = if self.upload == Upload::Verify {
            self.poll_verify(cx)
        } else {
            self.drain(cx, true)
                .map_err(anyhow::Error::new)
                .map_ok(|()| {
                    self.upload = Upload::Body;
                    if let Some(observer) = self.observer.take() {
                        observer.milestone_once(flow_observation::Milestone::TargetRequestSent);
                    }
                })
        };
        if result.is_pending() {
            self.waiters = Some(waiters);
        } else {
            waiters.0[reading as usize].take();
            waiters.0[!reading as usize].wake();
        }
        result.map_err(|e| self.fail(e))
    }

    fn poll_verify(&mut self, cx: &mut Context<'_>) -> Poll<anyhow::Result<()>> {
        while ready!(self.poll_record(cx, true))? {}
        self.upload = Upload::Done;
        if self.plain.is_empty() {
            self.recv = Vec::new();
        }
        Poll::Ready(Ok(()))
    }

    fn poll_end(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.upload == Upload::Terminator {
            if let Err(error) = ready!(self.drain(cx, true)) {
                if !self
                    .peer_end
                    .as_ref()
                    .is_some_and(|end| end.omitted(&error, self.sent))
                {
                    // A failed WS upload may still have authenticated replies
                    // queued ahead of the carrier error. Never wait for more.
                    let waiters = Arc::clone(self.waiters.get_or_insert_default());
                    let wake = waker_ref(&waiters);
                    let probe = &mut Context::from_waker(&wake);
                    while matches!(self.poll_record(probe, true), Poll::Ready(Ok(true))) {}
                    return Poll::Ready(Err(self.fail(error.into())));
                }
                self.upload = Upload::Verify;
            } else {
                self.upload = Upload::Done;
            }
            self.wire = Vec::new();
        }
        self.poll_shared(cx, false)
    }

    fn poll_field(
        &mut self,
        cx: &mut Context<'_>,
        size: usize,
        verify: bool,
    ) -> Poll<anyhow::Result<()>> {
        let start = self.plain.end;
        let header = matches!(self.stage, Response::HeaderLen | Response::Header(_));
        let map = |e: io::Error| {
            if header && !self.session.ambiguous_header_io {
                response_header_fault(e.into())
            } else if verify && !header && e.kind() == io::ErrorKind::UnexpectedEof {
                super::NodeFailure(e.into()).into()
            } else {
                anyhow::Error::new(e)
            }
        };
        self.recv.resize(start + size, 0);
        while self.received < size {
            let mut buf = ReadBuf::new(&mut self.recv[start + self.received..]);
            let result = Pin::new(&mut self.server).poll_read(cx, &mut buf);
            let n = buf.filled().len();
            if result.is_pending() && start + self.received == 0 {
                self.recv = Vec::new();
            }
            ready!(result).map_err(map)?;
            if n == 0 {
                if matches!(self.stage, Response::Size) && self.received == 0 {
                    self.stage = Response::Eof;
                    break;
                }
                let eof = io::Error::from(io::ErrorKind::UnexpectedEof);
                // sing-vmess may defer its response until target data arrives.
                return Poll::Ready(Err(
                    if matches!(self.stage, Response::HeaderLen) && self.received == 0 {
                        eof.into()
                    } else {
                        map(eof)
                    },
                ));
            }
            self.received += n;
        }
        self.received = 0;
        Poll::Ready(Ok(()))
    }

    // Return one authenticated record, or false at EOF. A normal read may
    // stop at the masked empty length; WS omission must authenticate its tag.
    fn poll_record(&mut self, cx: &mut Context<'_>, verify: bool) -> Poll<anyhow::Result<bool>> {
        use Response::*;
        loop {
            let size = match self.stage {
                HeaderLen => 2 + GCM_TAG_LEN,
                Header(len) => len,
                Size => 2,
                Chunk(GCM_TAG_LEN) if !verify => return Poll::Ready(Ok(false)),
                Chunk(len) if len != GCM_TAG_LEN && self.response.next.is_none() => {
                    return Poll::Ready(Err(super::source_drained().into()));
                }
                Chunk(len) => len,
                Eof if verify => {
                    return Poll::Ready(Err(fault("missing VMess response terminator")));
                }
                Eof => return Poll::Ready(Ok(false)),
            };
            ready!(self.poll_field(cx, size, verify))?;
            let start = self.plain.end;
            let session = &self.session;
            let data = &mut self.recv[start..];
            self.stage = match self.stage {
                HeaderLen | Header(_) => {
                    let length = matches!(self.stage, HeaderLen);
                    let (key, iv) = if length {
                        (KDF_SALT_RESP_LEN_KEY, KDF_SALT_RESP_LEN_IV)
                    } else {
                        (KDF_SALT_RESP_KEY, KDF_SALT_RESP_IV)
                    };
                    let hdr = VmessHandler::open(
                        &kdf16(&session.resp_key, key, &[]),
                        &kdf12(&session.resp_iv, iv, &[]),
                        data,
                    )
                    .map_err(|_| fault("VMess response header decrypt failed"))?;
                    if length {
                        let len = u16::from_be_bytes([hdr[0], hdr[1]]) as usize;
                        if !(4..=256).contains(&len) {
                            return Poll::Ready(Err(fault("invalid VMess response header length")));
                        }
                        Header(len + GCM_TAG_LEN)
                    } else {
                        if hdr[0] != session.resp_header {
                            return Poll::Ready(Err(fault(
                                "unexpected VMess response header byte",
                            )));
                        }
                        self.complete_header = hdr[2] == 0 || hdr.len() >= 4 + usize::from(hdr[3]);
                        Size
                    }
                }
                Size => {
                    let len = self.response.size.decode_len([data[0], data[1]]) as usize;
                    if !(GCM_TAG_LEN..=CHUNK_MAX_LEN + GCM_TAG_LEN).contains(&len) {
                        return Poll::Ready(Err(fault("invalid VMess chunk size")));
                    }
                    if len > GCM_TAG_LEN
                        && verify
                        && self.plain.len() + len - GCM_TAG_LEN > 65536 + CHUNK_MAX_LEN
                    {
                        return Poll::Ready(Err(fault(
                            "VMess response tail exceeds closed WebSocket",
                        )));
                    }
                    Chunk(len)
                }
                Chunk(len) => {
                    self.response.open(data)?;
                    self.plain.end += len - GCM_TAG_LEN;
                    self.recv.truncate(self.plain.end);
                    if len == GCM_TAG_LEN {
                        if !self.complete_header {
                            return Poll::Ready(Err(fault(
                                "invalid VMess response header command length",
                            )));
                        }
                        self.stage = Eof;
                        return Poll::Ready(Ok(false));
                    }
                    self.stage = Size;
                    if self.response.next.is_none()
                        && let Some(budget) = &self.budget
                    {
                        budget.remaining.store(0, Ordering::Release);
                    }
                    return Poll::Ready(Ok(true));
                }
                Eof => Eof,
            };
            self.recv.truncate(start);
        }
    }
}

impl AsyncRead for VmessStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        let shared = if s.plain.is_empty() {
            s.poll_shared(cx, true)
        } else {
            Poll::Ready(Ok(()))
        };
        // A close proof may stage data before failing or waiting for the tag.
        if s.plain.is_empty() {
            ready!(shared)?;
            if out.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            if s.budget.is_some() && s.response.next.is_none() {
                return Poll::Ready(Err(super::source_drained()));
            }
            let record = s.poll_record(cx, false);
            if record.is_pending() {
                s.waiters.get_or_insert_default().0[1].register(cx.waker());
            }
            if !ready!(record).map_err(|e| s.fail(e))? {
                s.recv = Vec::new();
                return Poll::Ready(Ok(()));
            }
        }
        let n = s.plain.len().min(out.remaining());
        out.put_slice(&s.recv[s.plain.start..s.plain.start + n]);
        s.plain.start += n;
        if s.plain.is_empty() {
            if s.failure.is_some() || matches!(s.stage, Response::Eof) {
                s.recv = Vec::new();
            } else {
                s.recv.drain(..s.plain.end);
            }
            s.plain = 0..0;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for VmessStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        ready!(s.poll_shared(cx, false))?;
        if !matches!(s.upload, Upload::Body | Upload::Collecting) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if s.upload == Upload::Body {
            ready!(s.drain(cx, false)).map_err(|e| s.fail(e.into()))?;
            // One final nonce is reserved for the authenticated upload EOF.
            if s.request.next == Some(u16::MAX) {
                return Poll::Ready(Err(super::source_drained()));
            }
            if s.left == 0 {
                s.left = s.budget.as_ref().map_or(buf.len().min(CHUNK_MAX_LEN), |b| {
                    b.declared.load(Ordering::Acquire)
                });
            }
            if s.left == 0 {
                return Poll::Ready(Err(io::ErrorKind::InvalidInput.into()));
            }
            s.upload = Upload::Collecting;
            s.wire.reserve(2 + CHUNK_MAX_LEN + GCM_TAG_LEN);
            s.wire.extend([0; 2]);
        }
        let n = buf
            .len()
            .min(s.left.min(CHUNK_MAX_LEN) - (s.wire.len() - 2));
        s.marked |= relay_upload::is_terminator();
        s.wire.extend_from_slice(&buf[..n]);
        if s.wire.len() - 2 == s.left.min(CHUNK_MAX_LEN) {
            s.left -= s.wire.len() - 2;
            s.request.seal(&mut s.wire).map_err(|e| s.fail(e.into()))?;
            s.upload = Upload::Body;
            if let Some(b) = &s.budget {
                // Never reopen admission after the response direction drained.
                let remaining =
                    usize::from(u16::MAX - s.request.next.unwrap_or(u16::MAX)) * CHUNK_MAX_LEN;
                b.remaining.fetch_min(remaining, Ordering::Release);
            }
            // Sealing took custody. FramePoison must see the positive write
            // even when the carrier fails after only a ciphertext prefix.
            if let Poll::Ready(Err(e)) = s.drain(cx, false) {
                s.fail(e.into());
            }
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        ready!(s.poll_shared(cx, false))?;
        if s.left != 0 {
            return Poll::Ready(Err(io::ErrorKind::InvalidInput.into()));
        }
        if s.upload != Upload::Body {
            return s.poll_end(cx);
        }
        s.drain(cx, true).map_err(|e| s.fail(e.into()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let s = self.get_mut();
        ready!(s.poll_shared(cx, false))?;
        if s.left != 0 {
            return Poll::Ready(Err(io::ErrorKind::InvalidInput.into()));
        }
        if s.upload == Upload::Body {
            ready!(s.drain(cx, false)).map_err(|e| s.fail(e.into()))?;
            s.wire.extend([0; 2]);
            s.request.seal(&mut s.wire).map_err(|e| s.fail(e.into()))?;
            s.marked = true;
            s.upload = Upload::Terminator;
        }
        s.poll_end(cx)
    }
}

impl VmessHandler {
    pub fn new() -> Self {
        Self
    }

    /// Derive the command key: `MD5(uuid || CMD_KEY_SUFFIX)`.
    fn derive_cmd_key(uuid: &[u8]) -> [u8; 16] {
        let mut h = Md5::new();
        h.update(uuid);
        h.update(CMD_KEY_SUFFIX);
        h.finalize().into()
    }

    /// `CreateAuthID`: AES-128 single-block encryption of
    /// `ts(8 BE) | rand(4) | crc32(ts|rand)(4 BE)` under the auth-ID key.
    fn create_auth_id(cmd_key: &[u8; 16], ts: u64, rand4: [u8; 4]) -> [u8; 16] {
        use aes_gcm::aes::cipher::BlockCipherEncrypt;
        let mut block = [0u8; 16];
        block[..8].copy_from_slice(&ts.to_be_bytes());
        block[8..12].copy_from_slice(&rand4);
        let crc = crc32_ieee(&block[..12]);
        block[12..].copy_from_slice(&crc.to_be_bytes());
        let key = kdf16(cmd_key, KDF_SALT_AUTH_ID, &[]);
        let cipher = aes_gcm::aes::Aes128::new_from_slice(&key).expect("key length");
        cipher.encrypt_block((&mut block).into());
        block
    }

    /// Header plaintext per `EncodeRequestHeader` (fnv checksum included).
    fn build_header_plain(
        session: &Session,
        padding_len: u8,
        padding: &[u8],
        target: SocketAddr,
        target_domain: Option<&str>,
    ) -> anyhow::Result<Vec<u8>> {
        debug_assert_eq!(padding_len as usize, padding.len());
        let addr = SocksAddr::new(target, target_domain)?;
        let mut plain = Vec::with_capacity(41 + addr.encoded_len() + padding.len() + 4);
        plain.push(VMESS_VERSION);
        plain.extend_from_slice(&session.req_iv);
        plain.extend_from_slice(&session.req_key);
        plain.push(session.resp_header);
        plain.push(REQUEST_OPTION);
        plain.push((padding_len << 4) | SECURITY_AES128_GCM);
        plain.push(0);
        plain.push(CMD_TCP);
        plain.extend_from_slice(&target.port().to_be_bytes());
        // V2Ray writes port first, then ATYP + address
        // (protocol.AddressSerializer with PortThenAddress).
        match &addr {
            SocksAddr::V4(v4) => {
                plain.push(ATYP_VMESS.ipv4);
                plain.extend_from_slice(&v4.ip().octets());
            }
            SocksAddr::V6(v6) => {
                plain.push(ATYP_VMESS.ipv6);
                plain.extend_from_slice(&v6.ip().octets());
            }
            SocksAddr::Domain(domain, _) => {
                plain.push(ATYP_VMESS.domain);
                plain.push(domain.len() as u8);
                plain.extend_from_slice(domain.as_bytes());
            }
        }
        plain.extend_from_slice(padding);
        plain.extend_from_slice(&fnv1a32(&plain).to_be_bytes());
        Ok(plain)
    }

    /// `SealVMessAEADHeader`: auth_id | enc_len | conn_nonce | enc_header,
    /// both AEAD blocks authenticated with auth_id as AAD.
    fn seal_request_header(
        cmd_key: &[u8; 16],
        auth_id: &[u8; 16],
        conn_nonce: &[u8; 8],
        plain: &[u8],
    ) -> Vec<u8> {
        let extra: [&[u8]; 2] = [auth_id, conn_nonce];
        let len_key = kdf16(cmd_key, KDF_SALT_HEADER_LEN_KEY, &extra);
        let len_nonce = kdf12(cmd_key, KDF_SALT_HEADER_LEN_IV, &extra);
        let hdr_key = kdf16(cmd_key, KDF_SALT_HEADER_KEY, &extra);
        let hdr_nonce = kdf12(cmd_key, KDF_SALT_HEADER_IV, &extra);

        let mut out = Vec::with_capacity(16 + 18 + 8 + plain.len() + GCM_TAG_LEN);
        out.extend_from_slice(auth_id);
        out.extend_from_slice(&Self::seal_aad(
            &len_key,
            &len_nonce,
            &(plain.len() as u16).to_be_bytes(),
            auth_id,
        ));
        out.extend_from_slice(conn_nonce);
        out.extend_from_slice(&Self::seal_aad(&hdr_key, &hdr_nonce, plain, auth_id));
        out
    }

    fn seal_aad(key: &[u8; 16], nonce: &[u8; 12], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
        let cipher = aes_gcm::Aes128Gcm::new_from_slice(key).expect("valid key length");
        cipher
            .encrypt(
                <&aes_gcm::aead::Nonce<aes_gcm::Aes128Gcm>>::try_from(nonce.as_slice())
                    .expect("nonce size"),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .expect("seal")
    }

    fn open(
        key: &[u8; 16],
        nonce: &[u8; 12],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, aes_gcm::aead::Error> {
        let cipher = aes_gcm::Aes128Gcm::new_from_slice(key).expect("valid key length");
        cipher.decrypt(
            <&aes_gcm::aead::Nonce<aes_gcm::Aes128Gcm>>::try_from(nonce.as_slice())
                .expect("nonce size"),
            ciphertext,
        )
    }

    #[cfg(test)]
    fn open_aad(
        key: &[u8; 16],
        nonce: &[u8; 12],
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, aes_gcm::aead::Error> {
        let cipher = aes_gcm::Aes128Gcm::new_from_slice(key).expect("valid key length");
        cipher.decrypt(
            <&aes_gcm::aead::Nonce<aes_gcm::Aes128Gcm>>::try_from(nonce.as_slice())
                .expect("nonce size"),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
    }

    fn request_header(
        uuid_bytes: &[u8],
        target: SocketAddr,
        target_domain: Option<&str>,
        ambiguous_header_io: bool,
    ) -> anyhow::Result<(Vec<u8>, Session)> {
        let cmd_key = Self::derive_cmd_key(uuid_bytes);
        let session = Session::new(ambiguous_header_io);

        let mut rng = rand::rng();
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let auth_id = Self::create_auth_id(&cmd_key, ts, rng.random());
        let conn_nonce: [u8; 8] = rng.random();
        // dice.Roll(16): 0..=15 — the length lives in the high nibble.
        let padding_len: u8 = rng.random_range(0..16);
        let mut padding = vec![0u8; padding_len as usize];
        rng.fill_bytes(&mut padding);

        let plain =
            Self::build_header_plain(&session, padding_len, &padding, target, target_domain)?;
        let header_wire = Self::seal_request_header(&cmd_key, &auth_id, &conn_nonce, &plain);
        Ok((header_wire, session))
    }

    fn perform_handshake(
        uuid_bytes: &[u8],
        stream: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        target_domain: Option<&str>,
        ambiguous_header_io: bool,
    ) -> anyhow::Result<ProxyStream> {
        let (header_wire, session) =
            Self::request_header(uuid_bytes, target, target_domain, ambiguous_header_io)?;

        Ok(ProxyStream::new(
            Box::new(VmessStream::start(stream, header_wire, session)?),
            target,
            target_domain,
        ))
    }
}

impl VmessHandler {
    pub(super) async fn dial_hop(
        runtime: Arc<crate::runtime::NodeRuntime>,
        carrier: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        target_domain: Option<&str>,
        options: TunnelDialOptions,
        routed: bool,
    ) -> anyhow::Result<ProxyStream> {
        let uuid = uuid(&runtime.node)?;
        let stream = super::transport::wrap_tunnel(&runtime.node, carrier, options).await?;
        Self::perform_handshake(uuid.as_bytes(), stream, target, target_domain, routed)
    }
}

fn uuid(node: &Node) -> anyhow::Result<uuid::Uuid> {
    uuid::Uuid::parse_str(node.vmess().unwrap().uuid.as_deref().unwrap_or(""))
        .map_err(|error| anyhow::anyhow!("invalid VMess UUID: {}", error))
}

#[async_trait]
impl TcpOutbound for VmessHandler {
    async fn dial(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<ProxyStream> {
        let uuid = uuid(node)?;

        let stream = super::transport::wrap_transport(node, None, connect_timeout).await?;
        Self::perform_handshake(uuid.as_bytes(), stream, target, target_domain, false)
    }

    async fn dial_with_tcp(
        &self,
        node: &Node,
        target: SocketAddr,
        target_domain: Option<&str>,
        tcp: TcpStream,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<ProxyStream> {
        let uuid = uuid(node)?;

        let stream = super::transport::wrap_transport(node, Some(tcp), connect_timeout).await?;
        Self::perform_handshake(uuid.as_bytes(), stream, target, target_domain, false)
    }

    async fn dial_runtime(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        target_domain: Option<&str>,
        connect_timeout: std::time::Duration,
    ) -> anyhow::Result<ProxyStream> {
        let uuid = uuid(&runtime.node)?;
        let stream =
            super::transport::wrap_transport_runtime(&runtime, None, connect_timeout).await?;
        Self::perform_handshake(uuid.as_bytes(), stream, target, target_domain, false)
    }

    async fn dial_over(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        carrier: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        target_domain: Option<&str>,
        options: TunnelDialOptions,
    ) -> anyhow::Result<ProxyStream> {
        Self::dial_hop(runtime, carrier, target, target_domain, options, false).await
    }
}

#[async_trait]
impl WarmableOutbound for VmessHandler {
    async fn warm(
        &self,
        runtime: Arc<crate::runtime::NodeRuntime>,
        connect_timeout: std::time::Duration,
        _requirement: WarmRequirement,
    ) -> anyhow::Result<()> {
        super::transport::xhttp::XhttpRuntime::warm(&runtime, connect_timeout).await
    }
}

#[async_trait]
impl ProbeableOutbound for VmessHandler {}

/// `ShakeSizeParser` (encoding/auth.go): a SHAKE128 stream over the body IV
/// yielding the 2-byte XOR mask for each chunk's length field, in order.
struct ShakeSizeParser(shake::ShakeReader<168>);

impl ShakeSizeParser {
    fn new(iv: &[u8; 16]) -> Self {
        use sha3::digest::{ExtendableOutput, Update};
        let mut h = shake::Shake128::default();
        h.update(iv);
        Self(h.finalize_xof())
    }

    fn next_mask(&mut self) -> [u8; 2] {
        use sha3::digest::XofReader;
        let mut mask = [0u8; 2];
        self.0.read(&mut mask);
        mask
    }

    fn encode_len(&mut self, size: u16) -> [u8; 2] {
        let mask = self.next_mask();
        let [a, b] = size.to_be_bytes();
        [a ^ mask[0], b ^ mask[1]]
    }

    fn decode_len(&mut self, encoded: [u8; 2]) -> u16 {
        let mask = self.next_mask();
        u16::from_be_bytes([encoded[0] ^ mask[0], encoded[1] ^ mask[1]])
    }
}

/// `GenerateChunkNonce`: the 12-byte nonce is the body IV's first 12 bytes
/// with the first two replaced by the big-endian chunk counter.
fn chunk_nonce(iv: &[u8; 16], count: u16) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..2].copy_from_slice(&count.to_be_bytes());
    nonce[2..].copy_from_slice(&iv[2..12]);
    nonce
}

/// Per-direction body chunk coder: SHAKE128 length masking + AES-128-GCM.
/// The AEAD runs on BoringSSL (`AeadCtx`): RustCrypto's aes-gcm measured
/// ~0.4 GB/s single-core vs BoringSSL's multi-GB/s on AES-NI
/// (benches/ss_aead.rs, same finding as the Shadowsocks `AeadCipher`),
/// which made the VMess relay single-core-bound. The header AEAD and the
/// auth-ID block stay on RustCrypto — two AEAD ops and one AES block per
/// connection are not hot.
struct BodyChunks {
    ctx: boring::aead::AeadCtx,
    iv: [u8; 16],
    size: ShakeSizeParser,
    next: Option<u16>,
}

impl BodyChunks {
    fn new(key: &[u8; 16], iv: &[u8; 16]) -> anyhow::Result<Self> {
        Ok(Self {
            ctx: boring::aead::AeadCtx::new_default_tag(
                &boring::aead::Algorithm::aes_128_gcm(),
                key,
            )?,
            iv: *iv,
            size: ShakeSizeParser::new(iv),
            next: Some(0),
        })
    }

    fn take_nonce(&mut self) -> io::Result<[u8; 12]> {
        let count = self.next.ok_or_else(crate::proxy::source_drained)?;
        self.next = count.checked_add(1);
        Ok(chunk_nonce(&self.iv, count))
    }

    fn seal(&mut self, wire: &mut Vec<u8>) -> io::Result<()> {
        let len = wire.len() - 2;
        if len != 0 && self.next == Some(u16::MAX) {
            return Err(super::source_drained());
        }
        let nonce = self.take_nonce()?;
        wire[..2].copy_from_slice(&self.size.encode_len((len + GCM_TAG_LEN) as u16));
        wire.resize(2 + len + GCM_TAG_LEN, 0);
        let (body, tag) = wire[2..].split_at_mut(len);
        self.ctx
            .seal_in_place(&nonce, body, tag, b"")
            .map(|_| ())
            .map_err(io::Error::other)
    }

    fn open(&mut self, wire: &mut [u8]) -> anyhow::Result<()> {
        let nonce = self.take_nonce()?;
        let (body, tag) = wire.split_at_mut(wire.len() - GCM_TAG_LEN);
        self.ctx
            .open_in_place(&nonce, body, tag, b"")
            .map_err(|_| fault("VMess response chunk decrypt failed"))
    }
}

fn fault(message: &'static str) -> anyhow::Error {
    super::NodeFailure(anyhow::anyhow!(message)).into()
}

fn response_header_fault(error: anyhow::Error) -> anyhow::Error {
    super::NodeFailure(error.context("VMess response header")).into()
}

#[cfg(test)]
pub(super) mod test_support;

#[cfg(test)]
mod tests;
