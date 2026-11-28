use std::io::{self, IoSliceMut};

use quinn::udp::{RecvMeta, Transmit, UdpSocketState};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;

use crate::quic::gso_transmit_segments;

const MAX_GSO_WIRE_LEN: usize = 65507;

#[derive(Debug)]
pub(super) struct BatchIo {
    state: UdpSocketState,
    segments: usize,
}

impl BatchIo {
    pub(super) fn new(ipv6: bool, gso: bool, wire_mtu: usize) -> io::Result<Self> {
        // Quinn configures GRO and DONTFRAG on the initialization socket.
        // Its sendmsg/recvmmsg take the traffic socket separately, allowing
        // Hy2 to keep its original socket options without raw setsockopt.
        let domain = if ipv6 { Domain::IPV6 } else { Domain::IPV4 };
        let probe = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        let state = UdpSocketState::new((&probe).into())?;
        let segments = gso_transmit_segments(gso, state.max_gso_segments())
            .min((MAX_GSO_WIRE_LEN / wire_mtu).max(1));
        Ok(Self { state, segments })
    }

    pub(super) fn max_segments(&self) -> usize {
        self.segments.min(self.state.max_gso_segments())
    }

    pub(super) fn send(&self, socket: &UdpSocket, mut tx: Transmit<'_>) -> io::Result<bool> {
        let Some(stride) = tx.segment_size.filter(|&stride| stride < tx.contents.len()) else {
            self.state.try_send(socket.into(), &tx)?;
            return Ok(true);
        };
        if tx.contents.len() <= MAX_GSO_WIRE_LEN
            && tx.contents.len().div_ceil(stride) <= self.max_segments()
        {
            match self.state.try_send(socket.into(), &tx) {
                Ok(()) => return Ok(true),
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        || error.raw_os_error() == Some(libc::EMSGSIZE)
                        || self.state.max_gso_segments() == 1 => {}
                Err(error) => return Err(error),
            }
        }

        tx.segment_size = None;
        for (i, packet) in tx.contents.chunks(stride).enumerate() {
            tx.contents = packet;
            if let Err(error) = self.state.try_send(socket.into(), &tx) {
                return if i == 0 { Err(error) } else { Ok(false) };
            }
        }
        Ok(true)
    }

    pub(super) fn recv(
        &self,
        socket: &UdpSocket,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> io::Result<usize> {
        self.state.recv(socket.into(), bufs, meta)
    }
}
