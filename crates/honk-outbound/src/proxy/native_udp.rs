//! A prepared association has no reactor until the source wins publication.
use super::{
    MultiTargetTransport,
    shadowsocks::{ShadowsocksHandler, SsUdpCodec, padding_len},
    socks5::{Socks5Handler, Socks5UdpCodec},
};
use crate::{runtime::OutboundRuntimeRegistry, util::SocketAdmission};
use std::{
    io::{self, Read},
    net::{SocketAddr, TcpStream, UdpSocket},
    ops::Range,
    sync::Arc,
};

type Decoded = io::Result<Option<(Range<usize>, SocketAddr)>>;

enum Codec {
    Shadowsocks(Box<SsUdpCodec>),
    Socks5(Socks5UdpCodec, TcpStream),
}

pub struct NativeUdpSource {
    socket: UdpSocket,
    codec: Codec,
    admission: SocketAdmission,
    generation: Arc<OutboundRuntimeRegistry>,
}

impl NativeUdpSource {
    pub fn socket(&self) -> &UdpSocket {
        &self.socket
    }
    pub fn control(&self) -> Option<&TcpStream> {
        match &self.codec {
            Codec::Socks5(_, c) => Some(c),
            _ => None,
        }
    }
    pub fn check_control(&self) -> io::Result<()> {
        if let Some(mut c) = self.control() {
            super::socks5::check_control(crate::util::retry_interrupted(|| c.read(&mut [0])))?;
        }
        Ok(())
    }
    pub fn check_handoff(&self) -> io::Result<()> {
        if self.generation.is_shutdown() {
            return Err(super::PacketRejection::Cancelled.into());
        }
        self.admission.epoch.check()
    }
    pub fn into_transport(self) -> io::Result<Arc<dyn MultiTargetTransport>> {
        self.check_handoff()?;
        Ok(match self.codec {
            Codec::Shadowsocks(c) => Arc::new(c.transport(self.socket)?),
            Codec::Socks5(c, control) => {
                Arc::new(c.transport(self.socket, tokio::net::TcpStream::from_std(control)?)?)
            }
        })
    }
    pub fn send(
        &self,
        target: SocketAddr,
        domain: Option<&str>,
        payloads: &[&[u8]],
    ) -> io::Result<usize> {
        if payloads.is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        match &self.codec {
            Codec::Shadowsocks(c) => {
                c.try_send(&self.socket, target, domain, payloads, padding_len)
            }
            Codec::Socks5(c, _) => c.send(&self.socket, target, domain, payloads),
        }
        .map_err(super::send_size_refusal)
    }
    pub fn decoder(&self) -> impl FnMut(&mut [u8]) -> Decoded + '_ {
        let mut ss = match &self.codec {
            Codec::Shadowsocks(c) => Some(c.decoder()),
            Codec::Socks5(..) => None,
        };
        move |wire| match (&mut ss, &self.codec) {
            (Some(decode), _) => Ok(decode(wire)),
            (_, Codec::Socks5(c, _)) => c.decode(wire),
            _ => unreachable!(),
        }
    }
}

impl super::ProxyRegistry {
    pub async fn prepare_native_shared_source(
        &self,
        generation: Arc<OutboundRuntimeRegistry>,
        runtime: &Arc<crate::runtime::NodeRuntime>,
        target: SocketAddr,
        domain: Option<&str>,
        timeout: std::time::Duration,
    ) -> anyhow::Result<Option<Box<NativeUdpSource>>> {
        use super::RegisteredProtocol::*;
        let node = &runtime.node;
        let Some(entry @ (Shadowsocks | Socks5)) = self.find(node.protocol()) else {
            return Ok(None);
        };
        let current = generation
            .get_ref(&node.id)
            .is_some_and(|r| Arc::ptr_eq(r, runtime));
        if generation.is_shutdown() || !current {
            return Err(super::PacketRejection::Cancelled.into());
        }
        Self::packet_for_runtime(runtime, entry, target.port())?;
        let ((socket, admission), codec) = match entry {
            Shadowsocks => {
                let (s, c) = ShadowsocksHandler::connect_udp(node, target, domain, timeout).await?;
                (s, Codec::Shadowsocks(Box::new(c)))
            }
            Socks5 => {
                let (s, c, t) = Socks5Handler::connect_udp(node, target, domain, timeout).await?;
                (s, Codec::Socks5(c, t.into_std()?))
            }
            _ => unreachable!(),
        };
        Ok(Some(Box::new(NativeUdpSource {
            socket,
            codec,
            admission,
            generation,
        })))
    }
}
