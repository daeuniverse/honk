//! One bounded read per step, independent of the socket's readiness driver.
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

#[derive(Debug)]
pub(super) enum StripState {
    #[cfg(feature = "rprx")]
    Header {
        filled: u8,
        buf: [u8; 2],
    },
    #[cfg(feature = "rprx")]
    Addon {
        remaining: u8,
    },
    #[cfg(feature = "rprx")]
    Body,
    Ss(Box<Codec>),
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

pub struct SteadyTcp {
    pub(super) state: StripState,
    pub(super) pressure: crate::transport_quality::tcp::TcpPressure,
    pub(super) active: bool,
    pub(super) arm: bool,
}

type Ss = SsStream<tokio::net::TcpStream>;
// BoringSSL allocates the contexts behind both Rust cipher handles.
const SS_CONTEXTS: usize = 2 * size_of::<boring_sys::EVP_AEAD_CTX>();
impl ProxyStream {
    pub fn is_plain_ss(&self) -> bool {
        self._owner.is_none() && (*self.stream).as_any().is::<Ss>()
    }
    pub fn packet_extra(&self) -> usize {
        if self.is_plain_ss() {
            size_of::<Codec>() + SS_CONTEXTS
        } else {
            0
        }
    }
    pub fn into_packet_tcp(self) -> io::Result<(TcpStream, Box<SteadyTcp>)> {
        #[cfg(feature = "rprx")]
        if self.is_plain_vless() {
            return self.into_steady();
        }
        if !self.is_plain_ss() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let Ss {
            inner,
            pressure,
            codec,
        } = *self.stream.into_any().downcast::<Ss>().unwrap();
        Ok((
            inner.into_std()?,
            Box::new(SteadyTcp {
                pressure,
                state: StripState::Ss(Box::new(codec)),
                active: true,
                arm: false,
            }),
        ))
    }
}

impl SteadyTcp {
    pub fn ss(&mut self) -> Option<&mut Codec> {
        match &mut self.state {
            StripState::Ss(c) => Some(c),
            #[cfg(feature = "rprx")]
            _ => None,
        }
    }
    pub fn authenticated(&self) -> bool {
        match &self.state {
            StripState::Ss(c) => c.peer_authenticated,
            #[cfg(feature = "rprx")]
            _ => false,
        }
    }
    pub fn restored_bytes(&self) -> usize {
        match self.state {
            StripState::Ss(_) => size_of::<Ss>() + SS_CONTEXTS,
            #[cfg(feature = "rprx")]
            _ => Self::RESTORED_BYTES,
        }
    }
    pub fn restore_packet(self, socket: TcpStream) -> io::Result<Box<dyn AsyncReadWrite>> {
        match self.state {
            StripState::Ss(c) => Ok(Box::new(Ss {
                inner: tokio::net::TcpStream::from_std(socket)?,
                pressure: self.pressure,
                codec: *c,
            })),
            #[cfg(feature = "rprx")]
            _ => self.restore(socket),
        }
    }

    pub fn mailbox(&self) -> PressureMailbox {
        self.pressure.mailbox()
    }

    pub fn observe(
        &mut self,
        socket: &std::net::TcpStream,
        mailbox: &PressureMailbox,
        body_received: bool,
        now: Instant,
    ) -> bool {
        (self.active || self.arm)
            && body_received
            && self.pressure.publish(mailbox, now, || {
                crate::transport_quality::tcp::read_sample(socket, now)
            })
    }

    /// None requests a normal Stack loan; Some accounts one framing syscall instead.
    #[cfg(feature = "rprx")]
    pub fn strip(&mut self, mut socket: &std::net::TcpStream) -> Option<io::Result<usize>> {
        use io::Read;
        if matches!(self.state, StripState::Body | StripState::Ss(_)) {
            return None;
        }
        let Poll::Ready(n) = self.state.step(|buf| Poll::Ready(socket.read(buf))) else {
            unreachable!()
        };
        Some(n)
    }
}
