//! One socket, two independent axes. Only handoff and refusal erase stream types.
use super::{
    AsyncReadWrite, ProxyStream,
    shadowsocks::stream::{SsStream, codec::Codec},
};
pub use crate::transport_quality::PressureMailbox;
use std::io;
use std::net::TcpStream;
#[cfg(feature = "rprx")]
use std::task::{Poll, ready};
use std::time::Instant;

#[cfg(feature = "rprx")]
#[derive(Debug)]
pub(super) enum StripState {
    Header { filled: u8, buf: [u8; 2] },
    Addon { remaining: u8 },
    Body,
}

#[cfg(feature = "rprx")]
impl StripState {
    // EOF stays EOF even inside an addon. Never read ahead into the body.
    pub(super) fn step(
        &mut self,
        read: impl FnOnce(&mut [u8]) -> Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        match self {
            Self::Header { filled, buf } => {
                let n = ready!(read(&mut buf[*filled as usize..]))?;
                *filled += n as u8;
                if *filled == 2 {
                    let [version, remaining] = *buf;
                    if version != 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            super::NodeFailure(anyhow::anyhow!(
                                "VLESS: server rejected request (code 0x{version:02x})"
                            )),
                        )));
                    }
                    *self = if remaining == 0 {
                        Self::Body
                    } else {
                        Self::Addon { remaining }
                    };
                }
                Poll::Ready(Ok(n))
            }
            Self::Addon { remaining } => {
                let n = ready!(read(&mut [0; 255][..*remaining as usize]))?;
                *remaining -= n as u8;
                if *remaining == 0 {
                    *self = Self::Body;
                }
                Poll::Ready(Ok(n))
            }
            _ => unreachable!(),
        }
    }
}

use super::transport::MaybeTls;
#[cfg(feature = "rprx")]
use super::{
    RuntimeOwnedIo,
    vless::handler::stream::{Plain, ResponseHeaderStrip as Strip, VisionCodec, VisionTls},
    vmess::{self, VmessCodec, VmessStream},
};
pub(super) use crate::tls::TlsStep as Step;
use crate::{
    runtime::flow_observation::FlowObserver,
    tls::{BatchRead, TlsStream, bridge::tcp_io},
    transport_quality::tcp::{ObservedTcp, TcpPressure},
};
use honk_config::types::NodeProtocol;
use honk_quota::{MemoryCharge, MemoryReservation};
use io::{Read, Write};
use std::any::Any;
#[cfg(feature = "rprx")]
type Wrapped = RuntimeOwnedIo<Batch, Option<tokio::sync::OwnedSemaphorePermit>>;
type Ss = SsStream<tokio::net::TcpStream>;
pub(super) type Tls = TlsStream<ObservedTcp>;
type Batch = BatchRead<Tls>;
const CONTEXTS: usize = 2 * size_of::<boring_sys::EVP_AEAD_CTX>();
// Native session, certificate and two record arenas, separate from the Rust BIO.
const SSL_HEAP_BYTES: usize = 64 << 10;

pub(super) enum SyncCarrier {
    Raw(TcpStream),
    Tls(Box<Tls>),
}
enum SyncCodec {
    Passthrough,
    Shadowsocks(Box<Codec>),
    #[cfg(feature = "rprx")]
    VlessResp(StripState, bool),
    #[cfg(feature = "rprx")]
    Vision(Box<VisionCodec>),
    #[cfg(feature = "rprx")]
    Vmess(Box<VmessCodec>),
}
use SyncCodec::*;
pub struct SteadyTcp {
    codec: SyncCodec,
    carrier: SyncCarrier,
    pub(super) pressure: TcpPressure,
    active: bool,
    storage: Option<(MemoryCharge, Option<MemoryReservation>)>,
}
fn tls_bytes(t: &Tls) -> Option<usize> {
    (t.pending_write.is_none() && !t.get_ref().has_flight())
        .then(|| size_of::<Tls>() + SSL_HEAP_BYTES + t.get_ref().sync_bytes())
}
fn batch_bytes(b: &Batch) -> Option<usize> {
    b.pending_error.is_none().then(|| tls_bytes(&b.inner))?
}
fn transport_bytes(io: &dyn Any) -> Option<usize> {
    if io.is::<ObservedTcp>() {
        Some(0)
    } else {
        batch_bytes(io.downcast_ref()?)
    }
}
fn transport(io: Box<dyn AsyncReadWrite>) -> MaybeTls {
    match io.into_any().downcast::<ObservedTcp>() {
        Ok(t) => MaybeTls::Plain(t),
        Err(b) => MaybeTls::Tls(b.downcast::<Batch>().unwrap().inner),
    }
}
impl ProxyStream {
    pub fn is_plain_ss(&self) -> bool {
        self._owner.is_none() && (*self.stream).as_any().is::<Ss>()
    }
    pub fn packet_extra(&self, protocol: NodeProtocol) -> Option<usize> {
        if self._owner.is_some() {
            return None;
        }
        let io = (*self.stream).as_any();
        match protocol {
            NodeProtocol::SS if self.is_plain_ss() => Some(size_of::<Codec>() + CONTEXTS),
            NodeProtocol::Trojan => transport_bytes(io),
            #[cfg(feature = "rprx")]
            NodeProtocol::VMess => {
                let v = io.downcast_ref::<VmessStream>().filter(|v| v.stock())?;
                Some(
                    size_of::<VmessCodec>()
                        + CONTEXTS
                        + v.codec.buffered_bytes()
                        + transport_bytes((*v.server).as_any())?,
                )
            }
            #[cfg(feature = "rprx")]
            NodeProtocol::VLess => {
                if self.is_plain_vless() {
                    return Some(0);
                }
                if let Some(v) = io.downcast_ref::<Strip<Wrapped>>() {
                    return v
                        .inner
                        ._owner
                        .is_none()
                        .then(|| batch_bytes(&v.inner.inner))?;
                }
                let v = io.downcast_ref::<VisionTls>()?;
                let t = &v.inner.inner;
                (v.fresh()
                    && t.get_ref().exact()
                    && t.ssl().version2() == Some(boring::ssl::SslVersion::TLS1_3))
                .then_some(VisionCodec::BYTES + tls_bytes(t)?)
            }
            _ => None,
        }
    }
    pub fn into_packet_tcp(self, protocol: NodeProtocol) -> io::Result<Box<SteadyTcp>> {
        self.packet_extra(protocol)
            .ok_or(io::ErrorKind::InvalidInput)?;
        let (io, codec) = match protocol {
            NodeProtocol::SS => {
                let Ss {
                    inner,
                    pressure,
                    codec,
                } = *self.stream.into_any().downcast::<Ss>().unwrap();
                (
                    MaybeTls::Plain(Box::new(ObservedTcp {
                        inner,
                        pressure,
                        active: true,
                    })),
                    Shadowsocks(Box::new(codec)),
                )
            }
            NodeProtocol::Trojan => (transport(self.stream), Passthrough),
            #[cfg(feature = "rprx")]
            NodeProtocol::VMess => {
                let (server, c) = self
                    .stream
                    .into_any()
                    .downcast::<VmessStream>()
                    .unwrap()
                    .into_parts();
                (transport(server), Vmess(Box::new(c)))
            }
            #[cfg(feature = "rprx")]
            NodeProtocol::VLess => match self.stream.into_any().downcast::<Strip<Plain>>() {
                Ok(v) => (MaybeTls::Plain(v.inner.inner), VlessResp(v.state, v.arm)),
                Err(v) => match v.downcast::<Strip<Wrapped>>() {
                    Ok(v) => (
                        MaybeTls::Tls(v.inner.inner.inner),
                        VlessResp(v.state, v.arm),
                    ),
                    Err(v) => {
                        let mut io = None;
                        let mut c = v.downcast::<VisionTls>().unwrap().map(|s| {
                            io = Some(s.inner);
                            s.state
                        });
                        c.reserve();
                        (MaybeTls::Tls(io.unwrap()), Vision(Box::new(c)))
                    }
                },
            },
            _ => unreachable!(),
        };
        let (carrier, pressure, active) = match io {
            MaybeTls::Plain(t) => (SyncCarrier::Raw(t.inner.into_std()?), t.pressure, t.active),
            MaybeTls::Tls(t) => {
                let mut observer = None;
                let t = t
                    .into_sync(|tcp| {
                        observer = Some((tcp.pressure, tcp.active));
                        (tcp.inner, |inner| ObservedTcp {
                            inner,
                            pressure: TcpPressure::default(),
                            active: false,
                        })
                    })
                    .map_err(|(_, e)| e)?;
                let (pressure, active) = observer.unwrap();
                (SyncCarrier::Tls(Box::new(t)), pressure, active)
            }
        };
        Ok(Box::new(SteadyTcp {
            carrier,
            codec,
            active,
            pressure,
            storage: None,
        }))
    }
}
impl SyncCarrier {
    fn socket(&self) -> &TcpStream {
        match self {
            Self::Raw(s) => s,
            Self::Tls(t) => t.socket_ref().unwrap(),
        }
    }
    pub(super) fn tls(&mut self) -> &mut Tls {
        let Self::Tls(t) = self else { unreachable!() };
        t
    }
    fn read(&mut self, dst: &mut [u8]) -> io::Result<Step> {
        match self {
            Self::Raw(s) => tcp_io(|| s.read(dst)).map(Step::Bytes),
            Self::Tls(_) => self.tls().try_read_step(dst),
        }
    }
    pub(super) fn send(&mut self, src: &[u8], direct: bool) -> io::Result<(usize, Option<Step>)> {
        if !direct && let Self::Tls(t) = self {
            return Ok(match t.try_write_step(src)? {
                Step::Bytes(n) => (n, None),
                step => (0, Some(step)),
            });
        }
        tcp_io(|| self.socket().write(src)).map(|n| (n, None))
    }
}
#[cfg(feature = "rprx")]
impl vmess::SyncCarrier for SyncCarrier {
    fn read_step(&mut self, dst: &mut [u8]) -> io::Result<Step> {
        self.read(dst)
    }
    fn write_step(&mut self, src: &[u8]) -> io::Result<Step> {
        let (n, w) = self.send(src, false)?;
        Ok(w.unwrap_or(Step::Bytes(n)))
    }
}
#[cfg(feature = "rprx")]
impl StripState {
    pub(super) fn read(&mut self, io: &mut SyncCarrier, dst: &mut [u8]) -> io::Result<Step> {
        while !matches!(self, Self::Body) {
            let mut want = None;
            let n = self.step(|part| match io.read(part)? {
                Step::Bytes(n) => Poll::Ready(Ok(n)),
                step => {
                    want = Some(step);
                    Poll::Pending
                }
            })?;
            if let Some(step) = want {
                return Ok(step);
            }
            if n == Poll::Ready(0) {
                return Ok(Step::Eof);
            }
        }
        io.read(dst)
    }
}
impl SteadyTcp {
    pub fn socket(&self) -> &TcpStream {
        self.carrier.socket()
    }
    pub fn ss(&mut self) -> Option<(&TcpStream, &mut Codec)> {
        if let Shadowsocks(c) = &mut self.codec {
            Some((self.carrier.socket(), c))
        } else {
            None
        }
    }
    /// Root is charged during transit; reserve the queue cap before ADD, and
    /// transfer live buffer ownership only after registration succeeds.
    pub fn fund(&mut self, root: MemoryCharge) {
        self.storage = Some((root, None));
    }
    pub fn reserve(&self, charge: &mut MemoryCharge) -> io::Result<MemoryReservation> {
        let (root, _) = self.storage.as_ref().unwrap();
        let bytes = root.bytes();
        let n = match &self.codec {
            Shadowsocks(c) => c.buffered(),
            #[cfg(feature = "rprx")]
            Vmess(c) => c.buffered_bytes(),
            _ => 0,
        };
        #[cfg(feature = "rprx")]
        let bytes = if matches!(self.codec, Vmess(_)) {
            bytes - n
        } else {
            bytes
        };
        if !charge.try_grow(n) {
            return Err(io::ErrorKind::OutOfMemory.into());
        }
        charge.budgets()[0]
            .as_ref()
            .unwrap()
            .reserve(bytes)
            .ok_or(io::ErrorKind::OutOfMemory.into())
    }
    pub fn claim(&mut self, charge: MemoryCharge, reservation: MemoryReservation) {
        let (root, cap) = self.storage.as_mut().unwrap();
        match &mut self.codec {
            Shadowsocks(c) => c.claim(charge),
            #[cfg(feature = "rprx")]
            Vmess(c) => {
                c.claim(charge).expect("pre-funded VMess buffers");
                root.release(c.buffered_bytes());
            }
            _ => (),
        }
        debug_assert_eq!(root.bytes(), reservation.bytes());
        *cap = Some(reservation);
    }
    pub fn restored_bytes(&self) -> usize {
        let carrier = match &self.carrier {
            SyncCarrier::Raw(_) => size_of::<ObservedTcp>(),
            SyncCarrier::Tls(t) => size_of::<Batch>() + SSL_HEAP_BYTES + t.buffered_bytes(),
        };
        match self.codec {
            Shadowsocks(_) => size_of::<Ss>() + CONTEXTS,
            #[cfg(feature = "rprx")]
            Vision(_) => carrier + VisionCodec::BYTES,
            #[cfg(feature = "rprx")]
            VlessResp(..) => carrier + size_of::<Strip<Plain>>(),
            #[cfg(feature = "rprx")]
            Vmess(ref c) => carrier + size_of::<VmessStream>() + CONTEXTS + c.buffered_bytes(),
            _ => carrier,
        }
    }
    pub fn restore_packet(self) -> io::Result<Box<dyn AsyncReadWrite>> {
        let pressure = self.pressure;
        let active = self.active;
        let io = match self.carrier {
            SyncCarrier::Raw(s) => {
                let inner = tokio::net::TcpStream::from_std(s)?;
                if let Shadowsocks(c) = self.codec {
                    return Ok(Box::new(Ss {
                        inner,
                        pressure,
                        codec: *c,
                    }));
                }
                MaybeTls::Plain(Box::new(ObservedTcp {
                    inner,
                    pressure,
                    active,
                }))
            }
            SyncCarrier::Tls(t) => {
                let mut t = t.restore_async().map_err(|(_, e)| e)?;
                let tcp = t.get_mut().get_mut();
                tcp.pressure = pressure;
                tcp.active = active;
                MaybeTls::Tls(t)
            }
        };
        Ok(match self.codec {
            Passthrough => io.boxed(),
            #[cfg(feature = "rprx")]
            Vmess(c) => Box::new(VmessStream::from_parts(io.boxed(), *c)),
            #[cfg(feature = "rprx")]
            VlessResp(state, arm) => match io {
                MaybeTls::Plain(t) => Box::new(Strip {
                    inner: Plain::new(t, None),
                    state,
                    arm,
                }),
                MaybeTls::Tls(t) => Box::new(Strip {
                    inner: Wrapped::new(Batch::relay(t), None),
                    state,
                    arm,
                }),
            },
            #[cfg(feature = "rprx")]
            Vision(v) => {
                let MaybeTls::Tls(inner) = io else {
                    unreachable!()
                };
                Box::new(v.map(|state| Strip {
                    inner,
                    state,
                    arm: false,
                }))
            }
            Shadowsocks(_) => unreachable!(),
        })
    }
    pub fn mailbox(&self) -> PressureMailbox {
        self.pressure.mailbox()
    }
    pub fn authenticated(&self) -> bool {
        match &self.codec {
            Shadowsocks(c) => c.peer_authenticated,
            #[cfg(feature = "rprx")]
            VlessResp(..) => matches!(self.carrier, SyncCarrier::Tls(_)),
            _ => true,
        }
    }
    pub fn observe(&mut self, mailbox: &PressureMailbox, body: bool, now: Instant) -> bool {
        let active = self.active;
        #[cfg(feature = "rprx")]
        let active = active || matches!(self.codec, VlessResp(_, true));
        active
            && (body || self.authenticated())
            && self.pressure.publish(mailbox, now, || {
                crate::transport_quality::tcp::read_sample(self.carrier.socket(), now)
            })
    }
    pub fn take_request(&mut self) -> Option<FlowObserver> {
        #[cfg(feature = "rprx")]
        if let Vmess(c) = &mut self.codec
            && c.header_sent
        {
            return c.observer.take();
        }
        None
    }
    pub fn check_error(&mut self) -> io::Result<()> {
        match &mut self.codec {
            Shadowsocks(c) => c.check_error(),
            #[cfg(feature = "rprx")]
            Vmess(c) => c.check_error(),
            #[cfg(feature = "rprx")]
            Vision(v) => v.check_error(),
            _ => Ok(()),
        }
    }
    pub fn header_pending(&self) -> bool {
        #[cfg(feature = "rprx")]
        if let Vmess(c) = &self.codec {
            return !c.header_sent;
        }
        false
    }
    pub fn has_pending_write(&self) -> bool {
        match &self.codec {
            Shadowsocks(c) => c.tail(),
            #[cfg(feature = "rprx")]
            Vmess(c) => !c.header_sent || c.has_tail(),
            #[cfg(feature = "rprx")]
            Vision(c) => c.tail(),
            _ => false,
        }
    }
    pub fn has_runnable_input(&self) -> bool {
        matches!(&self.carrier, SyncCarrier::Tls(t) if t.has_buffered_input())
            || match &self.codec {
                Shadowsocks(c) => c.has_runnable_input(),
                #[cfg(feature = "rprx")]
                Vmess(c) => c.has_runnable_input(),
                #[cfg(feature = "rprx")]
                Vision(v) => v.has_runnable_input(),
                _ => false,
            }
    }
    pub fn downgrade(self: Box<Self>) -> (Box<Self>, bool) {
        #[cfg(feature = "rprx")]
        if let Vision(v) = &self.codec
            && let SyncCarrier::Tls(t) = &self.carrier
            && v.ready(t)
        {
            let mut proxy = self;
            let SyncCarrier::Tls(t) = proxy.carrier else {
                unreachable!()
            };
            let (tcp, tail) = t.into_raw_tcp().unwrap();
            debug_assert!(tail.is_empty());
            proxy.carrier = SyncCarrier::Raw(tcp);
            proxy.codec = Passthrough;
            proxy.storage = None;
            return (proxy, true);
        }
        (self, false)
    }
    pub fn try_read_step(&mut self, dst: &mut [io::IoSliceMut<'_>]) -> io::Result<Step> {
        let io = &mut self.carrier;
        match &mut self.codec {
            #[cfg(feature = "rprx")]
            VlessResp(s, _) if !matches!(s, StripState::Body) => s.read(io, &mut dst[0]),
            #[cfg(feature = "rprx")]
            Vision(v) => v.read_step(io, &mut dst[0]),
            #[cfg(feature = "rprx")]
            Vmess(c) => c.step_read(io, &mut dst[0]),
            _ if matches!(io, SyncCarrier::Raw(_)) => {
                tcp_io(|| io.socket().read_vectored(dst)).map(Step::Bytes)
            }
            _ => io.read(&mut dst[0]),
        }
    }
    pub fn try_write_step(
        &mut self,
        parts: &[io::IoSlice<'_>],
        _wire_progress: &mut bool,
    ) -> io::Result<(usize, Option<Step>)> {
        let io = &mut self.carrier;
        let src = parts.first().map_or(&[][..], |p| &p[..]);
        match &mut self.codec {
            #[cfg(feature = "rprx")]
            Vmess(c) if parts.is_empty() => Ok(match c.step_flush(io, _wire_progress)? {
                Step::Bytes(_) => (0, None),
                want => (0, Some(want)),
            }),
            #[cfg(feature = "rprx")]
            Vmess(c) => {
                let w = c.step_write(io, src, _wire_progress)?;
                Ok((w.accepted, w.blocked))
            }
            #[cfg(feature = "rprx")]
            Vision(v) => v.write_step(io, src),
            _ if matches!(io, SyncCarrier::Raw(_)) => {
                tcp_io(|| io.socket().write_vectored(parts)).map(|n| (n, None))
            }
            _ => io.send(src, false),
        }
    }
    /// Eof asks the pump for SHUT_WR; Bytes(0) is protocol-only EOF.
    pub fn try_shutdown_step(&mut self, _wire_progress: &mut bool) -> io::Result<Step> {
        #[cfg(feature = "rprx")]
        if let Vmess(c) = &mut self.codec {
            return c.step_finish_upload(&mut self.carrier, _wire_progress);
        }
        if let SyncCarrier::Tls(t) = &mut self.carrier {
            #[cfg(feature = "rprx")]
            if matches!(&self.codec, Vision(v) if v.direct()) {
                return Ok(Step::Eof);
            }
            return t.try_shutdown_step();
        }
        Ok(Step::Eof)
    }
}
