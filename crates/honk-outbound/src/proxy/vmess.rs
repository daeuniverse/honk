//! VMess AEAD outbound handler (alterId = 0).

mod uot;

use super::transport::relay_upload;
use super::uot::stream::FrameBudget;
use crate::runtime::flow_observation;
use crate::tls::bridge::IoPoll;
use crate::tls::{TlsStep, TlsStream, bridge::tcp_io};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use async_trait::async_trait;
use futures_util::task::{ArcWake, AtomicWaker, waker_ref};
use honk_config::node::Node;
use honk_quota::MemoryCharge;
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

pub trait SyncCarrier {
    fn read_step(&mut self, dst: &mut [u8]) -> io::Result<TlsStep>;
    fn write_step(&mut self, src: &[u8]) -> io::Result<TlsStep>;
}
impl SyncCarrier for &std::net::TcpStream {
    fn read_step(&mut self, dst: &mut [u8]) -> io::Result<TlsStep> {
        tcp_io(|| std::io::Read::read(self, dst)).map(TlsStep::Bytes)
    }
    fn write_step(&mut self, src: &[u8]) -> io::Result<TlsStep> {
        tcp_io(|| std::io::Write::write(self, src)).map(TlsStep::Bytes)
    }
}
impl<S: AsyncRead + AsyncWrite + Unpin> SyncCarrier for TlsStream<S> {
    fn read_step(&mut self, dst: &mut [u8]) -> io::Result<TlsStep> {
        self.try_read_step(dst)
    }
    fn write_step(&mut self, src: &[u8]) -> io::Result<TlsStep> {
        self.try_write_step(src)
    }
}
type Server = Box<dyn AsyncReadWrite>;
enum Driver<'a, 'b, C> {
    Async(&'a mut Server, &'a mut Context<'b>),
    Sync(&'a mut C, &'a mut Option<TlsStep>, &'a mut bool),
}
fn transfer(
    want: &mut Option<TlsStep>,
    direction: TlsStep,
    op: impl FnMut() -> io::Result<TlsStep>,
) -> IoPoll<usize> {
    *want = Some(match tcp_io(op) {
        Err(e) if e.get_ref().is_none() && e.kind() == io::ErrorKind::WouldBlock => direction,
        Ok(TlsStep::Bytes(n)) => return Poll::Ready(Ok(n)),
        Ok(TlsStep::Eof) => return Poll::Ready(Ok(0)),
        other => other?,
    });
    Poll::Pending
}
#[derive(Debug, PartialEq, Eq)]
pub struct VmessWrite {
    pub accepted: usize,
    pub blocked: Option<TlsStep>,
}
impl VmessWrite {
    fn progress(self) -> TlsStep {
        self.blocked.unwrap_or(TlsStep::Bytes(self.accepted))
    }
}
pub struct VmessStream {
    pub(super) server: Server,
    pub(super) codec: VmessCodec,
}

pub struct VmessCodec {
    pub(super) observer: Option<flow_observation::FlowObserver>,
    pub(super) header_sent: bool,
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
    verify_eof: bool,
    // Authenticated bytes precede an optional partial wire record. Only WS
    // close verification ever needs to hold more than one plaintext chunk.
    recv: Vec<u8>,
    received: usize,
    plain: std::ops::Range<usize>,
    failure: Option<(io::ErrorKind, crate::SharedError)>,
    charge: Option<MemoryCharge>,
}

impl std::fmt::Debug for VmessStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmessStream").finish_non_exhaustive()
    }
}

impl VmessStream {
    pub(super) fn stock(&self) -> bool {
        self.codec.peer_end.is_none() && self.codec.budget.is_none() && self.codec.waiters.is_none()
    }
    pub fn into_parts(mut self) -> (Server, VmessCodec) {
        self.codec.cool();
        (self.server, self.codec)
    }
    pub fn from_parts(server: Server, mut codec: VmessCodec) -> Self {
        codec.charge = None;
        Self { server, codec }
    }
    fn start(server: Server, header: Vec<u8>, session: Session) -> anyhow::Result<Self> {
        Self::new(server, (header, session), None)
    }

    fn new(
        server: Server,
        header: (Vec<u8>, Session),
        budget: Option<Arc<FrameBudget>>,
    ) -> anyhow::Result<Self> {
        let mut codec = VmessCodec::init(header, budget)?;
        codec.peer_end = relay_upload::WsPeerEnd::for_stream(server.as_ref());
        Ok(Self::from_parts(server, codec))
    }
}
impl VmessCodec {
    fn init(
        (wire, session): (Vec<u8>, Session),
        budget: Option<Arc<FrameBudget>>,
    ) -> anyhow::Result<Self> {
        Ok(Self {
            charge: None,
            peer_end: None,
            header_sent: false,
            observer: budget.is_none().then(flow_observation::current).flatten(),
            request: BodyChunks::new(&session.req_key, &session.req_iv)?,
            response: BodyChunks::new(&session.resp_key, &session.resp_iv)?,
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
            verify_eof: false,
            recv: Vec::new(),
            received: 0,
            plain: 0..0,
            failure: None,
        })
    }

    pub fn new(
        uuid: &[u8],
        target: SocketAddr,
        domain: Option<&str>,
        mut charge: MemoryCharge,
    ) -> anyhow::Result<Self> {
        // Even with a 255-byte name and maximal padding the request fits 384 bytes.
        Self::fund(&mut charge, 384)?;
        let header = VmessHandler::request_header(uuid, target, domain, false)?;
        let mut codec = Self::init(header, None)?;
        codec.claim(charge)?;
        Ok(codec)
    }
    pub fn claim(&mut self, mut charge: MemoryCharge) -> io::Result<()> {
        let n = self.cool();
        Self::fund(&mut charge, n)?;
        charge.shrink_to(n);
        self.charge = Some(charge);
        Ok(())
    }
    fn cool(&mut self) -> usize {
        if self.plain.is_empty() && self.received == 0 {
            self.recv = Vec::new();
        }
        // Header and WS flush receipts still own their sent offsets.
        if self.upload != Upload::Collecting && self.sent == self.wire.len() {
            self.wire = Vec::new();
            self.sent = 0;
        }
        self.buffered_bytes()
    }
    pub fn has_tail(&self) -> bool {
        self.upload != Upload::Collecting && self.sent < self.output().len()
    }
    pub fn check_error(&mut self) -> io::Result<()> {
        self.failure
            .clone()
            .map_or(Ok(()), |(kind, cause)| Err(io::Error::new(kind, cause)))
    }
    pub fn has_runnable_input(&self) -> bool {
        !self.plain.is_empty() || self.failure.is_some() || matches!(self.stage, Response::Eof)
    }
    pub fn buffered_bytes(&self) -> usize {
        self.recv.capacity() + self.output().capacity()
    }
    fn output(&self) -> &Vec<u8> {
        match &self.upload {
            Upload::Header(h) => h,
            _ => &self.wire,
        }
    }
    fn fund(c: &mut MemoryCharge, size: usize) -> io::Result<()> {
        c.try_grow(size.saturating_sub(c.bytes()))
            .then_some(())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    crate::LocalRefusal::InboundBudget,
                )
            })
    }
    fn reserve(&mut self, read: bool, need: usize) -> io::Result<()> {
        let cap = if read { self.output() } else { &self.recv }.capacity();
        let buf = if read { &mut self.recv } else { &mut self.wire };
        if need > buf.capacity() {
            if let Some(c) = &mut self.charge {
                Self::fund(c, cap + need)?;
            }
            let len = buf.len();
            buf.reserve_exact(need - len);
            if buf.capacity() > need {
                buf.resize(need, 0);
                *buf = std::mem::take(buf).into_boxed_slice().into_vec();
                buf.truncate(len);
            }
        }
        Ok(())
    }
    fn step<C: SyncCarrier>(
        &mut self,
        io: &mut C,
        wire_progress: &mut bool,
        op: impl FnOnce(&mut Self, &mut Driver<C>) -> IoPoll<usize>,
    ) -> io::Result<VmessWrite> {
        if self.charge.is_none() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut blocked = None;
        let result = op(self, &mut Driver::Sync(io, &mut blocked, wire_progress));
        let n = self.cool();
        if let Some(c) = &mut self.charge {
            c.shrink_to(n);
        }
        let accepted = if let Poll::Ready(n) = result? { n } else { 0 };
        Ok(VmessWrite { accepted, blocked })
    }
    pub fn step_read(&mut self, io: &mut impl SyncCarrier, dst: &mut [u8]) -> io::Result<TlsStep> {
        let mut out = ReadBuf::new(dst);
        Ok(
            match self
                .step(io, &mut false, |s, cx| {
                    s.read(cx, &mut out).map_ok(|_| out.filled().len())
                })?
                .progress()
            {
                TlsStep::Bytes(0) if !dst.is_empty() => TlsStep::Eof,
                r => r,
            },
        )
    }
    pub fn step_write(
        &mut self,
        io: &mut impl SyncCarrier,
        src: &[u8],
        wire_progress: &mut bool,
    ) -> io::Result<VmessWrite> {
        self.step(io, wire_progress, |s, cx| s.write(cx, src))
    }
    pub fn step_flush(
        &mut self,
        io: &mut impl SyncCarrier,
        wire_progress: &mut bool,
    ) -> io::Result<TlsStep> {
        self.step(io, wire_progress, |s, cx| s.flush(cx, false).map_ok(|_| 0))
            .map(VmessWrite::progress)
    }
    pub fn step_finish_upload(
        &mut self,
        io: &mut impl SyncCarrier,
        wire_progress: &mut bool,
    ) -> io::Result<TlsStep> {
        self.step(io, wire_progress, |s, cx| s.flush(cx, true).map_ok(|_| 0))
            .map(VmessWrite::progress)
    }

    fn fail(&mut self, err: anyhow::Error) -> io::Error {
        let kind = err
            .chain()
            .find_map(|e| e.downcast_ref::<io::Error>())
            .map_or(io::ErrorKind::InvalidData, io::Error::kind);
        let cause = crate::SharedError::new(err);
        self.upload = Upload::Done;
        self.failure = Some((kind, cause.clone()));
        if let Some(waiters) = self.waiters.take() {
            SharedWake::wake_by_ref(&waiters);
        }
        self.wire = Vec::new();
        self.received = 0;
        self.recv.truncate(self.plain.end);
        self.cool();
        io::Error::new(kind, cause)
    }

    fn drain(&mut self, cx: &mut Driver<impl SyncCarrier>, flush: bool) -> IoPoll<()> {
        let result = relay_upload::drive(self.marked, || {
            while self.sent < self.output().len() {
                let src = &self.output()[self.sent..];
                let n = ready!(match cx {
                    Driver::Async(io, cx) => Pin::new(io).poll_write(cx, src),
                    Driver::Sync(io, want, _) =>
                        transfer(want, TlsStep::WantWrite, || io.write_step(src)),
                })?;
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                // A subsequent wait (or error) must not erase this turn's wire progress.
                if let Driver::Sync(_, _, wrote) = cx {
                    **wrote = true;
                }
                self.sent += n;
            }
            if flush || self.marked {
                // Keep sent for WS omission proof across a pending flush.
                self.wire = Vec::new();
                if let Driver::Async(io, cx) = cx {
                    ready!(Pin::new(io).poll_flush(cx))?;
                }
            }
            self.wire.clear();
            self.sent = 0;
            self.marked = false;
            Poll::Ready(Ok(()))
        });
        // Header I/O already runs under the shared waker, not the writer's.
        if result.is_pending()
            && !matches!(self.upload, Upload::Header(_))
            && let Driver::Async(_, cx) = cx
        {
            self.waiters.get_or_insert_default().0[0].register(cx.waker());
        }
        result
    }

    // The carrier may retain only the last waker. Register both halves before
    // polling shared I/O so cancelling the last poller cannot strand its peer.
    fn poll_shared(&mut self, cx: &mut Driver<impl SyncCarrier>, reading: bool) -> IoPoll<()> {
        self.check_error()?;
        let op = match self.upload {
            Upload::Header(_) => Self::header,
            Upload::Verify => Self::poll_verify,
            _ => return Poll::Ready(Ok(())),
        };
        let Driver::Async(server, cx) = cx else {
            return op(self, cx).map_err(|e| self.fail(e));
        };
        let waiters = self.waiters.take().unwrap_or_default();
        waiters.0[reading as usize].register(cx.waker());
        let waker = waker_ref(&waiters);
        let result = op(
            self,
            &mut Driver::Async(server, &mut Context::from_waker(&waker)),
        );
        if result.is_pending() {
            self.waiters = Some(waiters);
        } else {
            waiters.0[reading as usize].take();
            waiters.0[!reading as usize].wake();
        }
        result.map_err(|e| self.fail(e))
    }
    fn header(&mut self, cx: &mut Driver<impl SyncCarrier>) -> Poll<anyhow::Result<()>> {
        ready!(self.drain(cx, true))?;
        self.upload = Upload::Body;
        self.header_sent = true;
        if matches!(cx, Driver::Async(..))
            && let Some(observer) = self.observer.take()
        {
            observer.milestone_once(flow_observation::Milestone::TargetRequestSent);
        }
        Poll::Ready(Ok(()))
    }

    fn poll_verify(&mut self, cx: &mut Driver<impl SyncCarrier>) -> Poll<anyhow::Result<()>> {
        while ready!(self.poll_record(cx, true))? {}
        self.upload = Upload::Done;
        self.cool();
        Poll::Ready(Ok(()))
    }

    fn poll_end(&mut self, cx: &mut Driver<impl SyncCarrier>) -> IoPoll<()> {
        if self.upload == Upload::Terminator {
            if let Err(error) = ready!(self.drain(cx, true)) {
                if !self
                    .peer_end
                    .as_ref()
                    .is_some_and(|end| end.omitted(&error, self.sent))
                {
                    // A failed WS upload may still have authenticated replies
                    // queued ahead of the carrier error. Never wait for more.
                    if let Driver::Async(server, _) = cx {
                        let waiters = Arc::clone(self.waiters.get_or_insert_default());
                        let wake = waker_ref(&waiters);
                        let probe = &mut Driver::<&std::net::TcpStream>::Async(
                            server,
                            &mut Context::from_waker(&wake),
                        );
                        while matches!(self.poll_record(probe, true), Poll::Ready(Ok(true))) {}
                    }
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
        cx: &mut Driver<impl SyncCarrier>,
        size: usize,
        verify: bool,
    ) -> Poll<anyhow::Result<()>> {
        let start = self.plain.end;
        let header = matches!(self.stage, Response::HeaderLen | Response::Header(_));
        let need = start + size;
        if matches!(cx, Driver::Sync(..)) {
            self.reserve(true, need)?;
        }
        let map = |e: io::Error| {
            if header && !self.session.ambiguous_header_io {
                response_header_fault(e.into())
            } else if verify && !header && e.kind() == io::ErrorKind::UnexpectedEof {
                super::NodeFailure(e.into()).into()
            } else {
                anyhow::Error::new(e)
            }
        };
        self.recv.resize(need, 0);
        while self.received < size {
            let dst = &mut self.recv[start + self.received..];
            let result = match cx {
                Driver::Async(io, cx) => {
                    let mut buf = ReadBuf::new(dst);
                    Pin::new(io)
                        .poll_read(cx, &mut buf)
                        .map_ok(|_| buf.filled().len())
                }
                Driver::Sync(io, want, _) => {
                    transfer(want, TlsStep::WantRead, || io.read_step(dst))
                }
            };
            if result.is_pending() && start + self.received == 0 {
                self.recv = Vec::new();
            }
            let n = ready!(result).map_err(map)?;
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

    // Only ordinary Tokio reads may stop at the masked empty length. WS
    // omission and synchronous reads need the complete authenticated tag.
    fn poll_record(
        &mut self,
        cx: &mut Driver<impl SyncCarrier>,
        verify: bool,
    ) -> Poll<anyhow::Result<bool>> {
        use Response::*;
        loop {
            let size = match self.stage {
                HeaderLen => 2 + GCM_TAG_LEN,
                Header(len) => len,
                Size => 2,
                Chunk(GCM_TAG_LEN) => {
                    self.verify_eof |=
                        verify || self.received > 0 || matches!(cx, Driver::Sync(..));
                    if !self.verify_eof {
                        return Poll::Ready(Ok(false));
                    }
                    GCM_TAG_LEN
                }
                Chunk(_) if self.response.next.is_none() => {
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
    fn read(&mut self, cx: &mut Driver<impl SyncCarrier>, out: &mut ReadBuf<'_>) -> IoPoll<()> {
        // A close proof may stage data before failing or waiting for the tag.
        if self.plain.is_empty() {
            let shared = self.poll_shared(cx, true);
            if self.plain.is_empty() {
                ready!(shared)?;
                if out.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
                if self.budget.is_some() && self.response.next.is_none() {
                    return Poll::Ready(Err(super::source_drained()));
                }
                let record = self.poll_record(cx, false);
                if record.is_pending()
                    && let Driver::Async(_, cx) = cx
                {
                    self.waiters.get_or_insert_default().0[1].register(cx.waker());
                }
                if !ready!(record).map_err(|e| self.fail(e))? {
                    self.recv = Vec::new();
                    return Poll::Ready(Ok(()));
                }
            }
        }
        let n = self.plain.len().min(out.remaining());
        out.put_slice(&self.recv[self.plain.start..self.plain.start + n]);
        self.plain.start += n;
        if self.plain.is_empty() {
            self.recv.drain(..self.plain.end);
            self.plain = 0..0;
            if self.has_runnable_input() {
                self.cool();
            }
        }
        Poll::Ready(Ok(()))
    }
    fn seal(&mut self) -> io::Result<()> {
        self.request
            .seal(&mut self.wire)
            .map_err(|e| self.fail(e.into()))
    }
    fn write(&mut self, cx: &mut Driver<impl SyncCarrier>, buf: &[u8]) -> IoPoll<usize> {
        ready!(self.poll_shared(cx, false))?;
        if !matches!(self.upload, Upload::Body | Upload::Collecting) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.upload == Upload::Body {
            ready!(self.drain(cx, false)).map_err(|e| self.fail(e.into()))?;
            // One final nonce is reserved for the authenticated upload EOF.
            if self.request.next == Some(u16::MAX) {
                return Poll::Ready(Err(super::source_drained()));
            }
            let left = match (&self.budget, self.left) {
                (Some(b), 0) => b.declared.load(Ordering::Acquire),
                (_, 0) => buf.len().min(CHUNK_MAX_LEN),
                (_, n) => n,
            };
            if left == 0 {
                return Poll::Ready(Err(io::ErrorKind::InvalidInput.into()));
            }
            let cap = match cx {
                Driver::Async(..) => CHUNK_MAX_LEN,
                Driver::Sync(..) => left.min(CHUNK_MAX_LEN),
            };
            self.reserve(false, 2 + cap + GCM_TAG_LEN)?;
            self.left = left;
            self.upload = Upload::Collecting;
            self.wire.extend([0; 2]);
        }
        let n = buf
            .len()
            .min(self.left.min(CHUNK_MAX_LEN) - (self.wire.len() - 2));
        self.marked |= matches!(cx, Driver::Async(..)) && relay_upload::is_terminator();
        self.wire.extend_from_slice(&buf[..n]);
        if self.wire.len() - 2 == self.left.min(CHUNK_MAX_LEN) {
            self.left -= self.wire.len() - 2;
            self.seal()?;
            self.upload = Upload::Body;
            if let Some(b) = &self.budget {
                // Never reopen admission after the response direction drained.
                let remaining =
                    usize::from(u16::MAX - self.request.next.unwrap_or(u16::MAX)) * CHUNK_MAX_LEN;
                b.remaining.fetch_min(remaining, Ordering::Release);
            }
            // Sealing took custody. FramePoison must see the positive write
            // even when the carrier fails after only a ciphertext prefix.
            if let Poll::Ready(Err(e)) = self.drain(cx, false) {
                self.fail(e.into());
            }
        }
        Poll::Ready(Ok(n))
    }

    fn flush(&mut self, cx: &mut Driver<impl SyncCarrier>, finish: bool) -> IoPoll<()> {
        ready!(self.poll_shared(cx, false))?;
        if self.left != 0 {
            return Poll::Ready(Err(io::ErrorKind::InvalidInput.into()));
        }
        if self.upload == Upload::Body {
            ready!(self.drain(cx, !finish)).map_err(|e| self.fail(e.into()))?;
            if !finish {
                return Poll::Ready(Ok(()));
            }
            self.reserve(false, 2 + GCM_TAG_LEN)?;
            self.wire.extend([0; 2]);
            self.seal()?;
            self.marked = true;
            self.upload = Upload::Terminator;
        }
        self.poll_end(cx)
    }
}
impl AsyncRead for VmessStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> IoPoll<()> {
        let s = self.get_mut();
        s.codec.read(
            &mut Driver::<&std::net::TcpStream>::Async(&mut s.server, cx),
            out,
        )
    }
}
impl AsyncWrite for VmessStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> IoPoll<usize> {
        let s = self.get_mut();
        s.codec.write(
            &mut Driver::<&std::net::TcpStream>::Async(&mut s.server, cx),
            buf,
        )
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> IoPoll<()> {
        let s = self.get_mut();
        s.codec.flush(
            &mut Driver::<&std::net::TcpStream>::Async(&mut s.server, cx),
            false,
        )
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> IoPoll<()> {
        let s = self.get_mut();
        s.codec.flush(
            &mut Driver::<&std::net::TcpStream>::Async(&mut s.server, cx),
            true,
        )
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

#[cfg(test)]
impl std::ops::Deref for VmessStream {
    type Target = VmessCodec;
    fn deref(&self) -> &VmessCodec {
        &self.codec
    }
}
#[cfg(test)]
impl std::ops::DerefMut for VmessStream {
    fn deref_mut(&mut self) -> &mut VmessCodec {
        &mut self.codec
    }
}

#[cfg(test)]
#[tokio::test]
async fn t2b_vmess_sync_plain_and_tls() {
    use crate::proxy::request_observation_support::{milestones, observed};
    use crate::tls::tests::{t2b_pair, t2b_tls};
    use TlsStep::*;
    use flow_observation::Milestone::TargetRequestSent;
    use tokio::io::AsyncReadExt;
    struct Short<'a>(&'a mut dyn SyncCarrier, usize, [bool; 2]);
    impl SyncCarrier for Short<'_> {
        fn read_step(&mut self, dst: &mut [u8]) -> io::Result<TlsStep> {
            if std::mem::take(&mut self.2[0]) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            self.0.read_step(dst)
        }
        fn write_step(&mut self, src: &[u8]) -> io::Result<TlsStep> {
            if std::mem::take(&mut self.2[1]) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            if self.1 == usize::MAX {
                return Ok(WantRead);
            }
            if self.1 == 0 {
                return Ok(WantWrite);
            }
            let n = src.len().min(self.1);
            self.1 -= n;
            self.0.write_step(&src[..n])
        }
    }
    async fn check(io: &mut dyn SyncCarrier, mut peer: impl AsyncRead + AsyncWrite + Unpin) {
        let (observer, events) = observed();
        let budget = honk_quota::MemoryBudget::new(32768);
        let charge = MemoryCharge::new([Some(budget.clone()), None]);
        let mut c = observer
            .scope(async {
                VmessCodec::new(&[1; 16], "127.0.0.1:80".parse().unwrap(), None, charge)
            })
            .await
            .unwrap();
        let header = c.output().clone();
        assert_eq!(budget.used(), header.len());
        let mut buf = [0; 16];
        let mut io = Short(io, 2, [false, true]);
        assert_eq!(c.step_read(&mut io, &mut buf).unwrap(), WantWrite);
        assert_eq!(c.sent, 2, "EINTR parked header");
        assert!(events.lock().is_empty());
        let stream = VmessStream::from_parts(Box::new(tokio::io::duplex(1).0), c);
        let (_, mut c) = stream.into_parts();
        assert!(c.has_tail() && budget.used() == 0);
        assert_eq!(
            c.step_flush(&mut io, &mut false).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        c.claim(MemoryCharge::new([None, Some(budget.clone())]))
            .unwrap();
        io.1 = header.len() - 2 + 3;
        assert_eq!(c.step_read(&mut io, &mut buf).unwrap(), WantRead);
        assert!(events.lock().is_empty() && c.header_sent);
        c.observer.take().unwrap().milestone_once(TargetRequestSent);
        assert_eq!(milestones(&events.lock(), TargetRequestSent), 1);
        use crate::{FaultOrigin, FaultPhase, LocalRefusal::InboundBudget, fault::local_refusal};
        let mut rx = VmessCodec::init((Vec::new(), test_support::fixed_session()), None).unwrap();
        rx.claim(MemoryCharge::new([None, Some(budget.clone())]))
            .unwrap();
        let hold = budget.reserve(budget.available()).unwrap();
        let mut wrote = false;
        for e in [
            c.step_write(&mut io, b"hello vmess", &mut wrote)
                .unwrap_err(),
            c.step_finish_upload(&mut io, &mut wrote).unwrap_err(),
            rx.step_read(&mut io, &mut buf).unwrap_err(),
            rx.check_error().unwrap_err(),
        ] {
            assert_eq!(e.kind(), io::ErrorKind::OutOfMemory);
            assert_eq!(local_refusal(&e), Some(InboundBudget));
            let origin = FaultOrigin::from_cause(&e, FaultPhase::PostSetupNoReply);
            let kind = InboundBudget;
            assert_eq!(origin, FaultOrigin::LocalRefusal { kind });
        }
        assert!(!wrote && c.buffered_bytes() == 0);
        drop(hold);
        let w = c.step_write(&mut io, b"hello vmess", &mut wrote).unwrap();
        assert!(wrote);
        assert_eq!((w.accepted, w.blocked), (11, Some(WantWrite)));
        assert!(c.has_tail());
        assert_eq!(budget.used(), 29);
        io.1 = usize::MAX;
        let w = c.step_write(&mut io, b"more", &mut false).unwrap();
        assert_eq!((w.accepted, w.blocked), (0, Some(WantRead)));
        assert_eq!(c.sent, 3);
        for (limit, end, progress) in [
            (0, WantWrite, false),
            (28, WantWrite, true),
            (16, Bytes(0), true),
        ] {
            io.1 = limit;
            let mut wrote = false;
            assert_eq!(c.step_finish_upload(&mut io, &mut wrote).unwrap(), end);
            assert_eq!((wrote, c.buffered_bytes()), (progress, budget.used()));
        }
        assert!(!c.has_tail());
        c.check_error().unwrap();
        let mut expected = header;
        let mut req = BodyChunks::new(&c.session.req_key, &c.session.req_iv).unwrap();
        for part in [b"hello vmess".as_slice(), b""] {
            expected.extend(req.seal_chunk(part).unwrap());
        }
        let mut got = vec![0; expected.len()];
        peer.read_exact(&mut got).await.unwrap();
        assert_eq!(got, expected);
        assert_eq!(budget.used(), 0);
        assert_eq!(milestones(&events.lock(), TargetRequestSent), 1);
    }
    let (tcp, peer) = t2b_pair().await;
    check(&mut &tcp.into_std().unwrap(), peer).await;
    let (tls, peer) = t2b_tls(crate::tls::RecordReads::Buffered).await;
    let mut sync = tls.into_sync(|tcp| (tcp, std::convert::identity)).unwrap();
    check(&mut sync, peer).await;
    assert_eq!(sync.try_shutdown_step().unwrap(), Eof);
}

#[cfg(test)]
#[tokio::test]
async fn t2b_vmess_mid_terminator() -> anyhow::Result<()> {
    use futures_util::FutureExt;
    use test_support::{fixed_session, hex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let budget = honk_quota::MemoryBudget::new(384);
    for n in [0, 7, 15] {
        for truncate in [false, true] {
            let session = fixed_session();
            let mut body = BodyChunks::new(&session.resp_key, &session.resp_iv).unwrap();
            let (tcp, mut peer) = crate::tls::tests::t2b_pair().await;
            let mut stream = VmessStream::start(Box::new(tcp), vec![1], session).unwrap();
            let mut wire =
                hex("1ed5e218e618e8c5350363b980c93de5efa06015b5dc7a63f67ab72353ff9aa4f47a9ee044da");
            let mut buf = vec![0; CHUNK_MAX_LEN];
            wire.extend(body.seal_chunk(&buf).unwrap());
            peer.write_all(&wire).await?;
            stream.read_exact(&mut buf).await?;
            stream.flush().await?;
            let tag = body.seal_chunk(b"").unwrap();
            assert_eq!(tag.len(), 18);
            peer.write_all(&tag[..2 + n]).await?;
            for pass in 0..2 {
                let (server, mut c) = stream.into_parts();
                let idle = c.buffered_bytes();
                let charge = MemoryCharge::new([None, Some(budget.clone())]);
                c.claim(charge).unwrap();
                if pass == 0 {
                    assert_eq!((idle, budget.used()), (0, 0));
                }
                let tcp = server.into_any().downcast::<TcpStream>().unwrap();
                let raw = tcp.into_std()?;
                assert_eq!(c.step_read(&mut &raw, &mut buf).unwrap(), TlsStep::WantRead);
                assert_eq!(c.received, n);
                let tcp = TcpStream::from_std(raw)?;
                stream = VmessStream::from_parts(Box::new(tcp), c);
                let poll = stream.read(&mut buf).now_or_never();
                assert!(poll.is_none(), "early EOF after {n} tag bytes");
            }
            if !truncate {
                peer.write_all(&tag[2 + n..]).await?;
            }
            peer.shutdown().await?;
            let result = stream.read(&mut buf).await.map_err(|e| e.kind());
            let eof = Err(io::ErrorKind::UnexpectedEof);
            assert_eq!(result, if truncate { eof } else { Ok(0) });
        }
    }
    Ok(())
}
