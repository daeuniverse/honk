use std::io::{self, IoSliceMut};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use quinn::udp::{RecvMeta, Transmit, UdpSocketState};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::Interest;
use tokio::net::UdpSocket;

use crate::quic::{clamp_quic_payload_size, gso_transmit_segments};

use super::SALAMANDER_SALT_LEN;

const MAX_GSO_WIRE_LEN: usize = 65507;

fn wire_mtu(mtu: u16, obfs: bool) -> usize {
    usize::from(clamp_quic_payload_size(mtu)) + usize::from(obfs) * SALAMANDER_SALT_LEN
}

#[derive(Debug)]
pub(super) struct BatchIo {
    state: UdpSocketState,
    segments: AtomicUsize,
    recv_batch: AtomicBool,
}

impl BatchIo {
    pub(super) fn new(ipv6: bool, gso: bool, mtu: u16, obfs: bool) -> io::Result<Self> {
        // Quinn configures GRO and DONTFRAG on the initialization socket.
        // Its sendmsg/recvmmsg take the traffic socket separately, relying on
        // UdpSocketState not caching socket-bound address or only_v6 state, so
        // Hy2 keeps its original traffic socket options without raw setsockopt.
        let domain = if ipv6 { Domain::IPV6 } else { Domain::IPV4 };
        let probe = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        let state = UdpSocketState::new((&probe).into())?;
        let segments = gso_transmit_segments(gso, state.max_gso_segments())
            .min((MAX_GSO_WIRE_LEN / wire_mtu(mtu, obfs)).max(1));
        Ok(Self {
            state,
            segments: AtomicUsize::new(segments),
            recv_batch: AtomicBool::new(true),
        })
    }

    pub(super) fn max_segments(&self) -> usize {
        self.segments
            .load(Ordering::Relaxed)
            .min(self.state.max_gso_segments())
    }

    pub(super) fn recv_batch_enabled(&self) -> bool {
        self.recv_batch.load(Ordering::Relaxed)
    }

    pub(super) fn disable_recv_batch(&self, error: &io::Error) {
        if self.recv_batch.swap(false, Ordering::Relaxed) {
            tracing::warn!(
                %error,
                "Hysteria2 UDP recvmmsg unavailable; latching to single-packet receives"
            );
        }
    }

    fn latch_gso_fallback(&self, wire_len: usize, stride: usize) {
        let previous = self.segments.swap(1, Ordering::Relaxed);
        if previous > 1 {
            tracing::warn!(
                previous_segments = previous,
                wire_len,
                stride,
                "Hysteria2 UDP GSO send failed; latching to single-packet sends"
            );
        }
    }

    pub(super) fn send(&self, socket: &UdpSocket, tx: Transmit<'_>) -> io::Result<bool> {
        self.send_with(socket, tx, |socket, tx| {
            self.state.send_with_status(socket.into(), tx)
        })
    }

    fn send_with(
        &self,
        socket: &UdpSocket,
        mut tx: Transmit<'_>,
        mut submit: impl FnMut(&UdpSocket, &Transmit<'_>) -> io::Result<bool>,
    ) -> io::Result<bool> {
        let Some(stride) = tx.segment_size.filter(|&stride| stride < tx.contents.len()) else {
            tx.segment_size = None;
            return socket.try_io(Interest::WRITABLE, || submit(socket, &tx));
        };
        if tx.contents.len() <= MAX_GSO_WIRE_LEN
            && tx.contents.len().div_ceil(stride) <= self.max_segments()
        {
            let sent = socket.try_io(Interest::WRITABLE, || submit(socket, &tx))?;
            if sent {
                return Ok(true);
            }
            self.latch_gso_fallback(tx.contents.len(), stride);
        }

        tx.segment_size = None;
        for (i, packet) in tx.contents.chunks(stride).enumerate() {
            tx.contents = packet;
            match socket.try_io(Interest::WRITABLE, || submit(socket, &tx)) {
                Ok(true) => {}
                Ok(false) => return Ok(false),
                Err(error) => return if i == 0 { Err(error) } else { Ok(false) },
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn gso_wouldblock_propagates_without_splitting_and_clears_readiness() {
        let batch = BatchIo::new(false, true, 1400, false).unwrap();
        if batch.max_segments() <= 1 {
            return;
        }
        let initial_segments = batch.max_segments();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = socket.local_addr().unwrap();
        socket.writable().await.unwrap();

        let payload = [0xaa; 128];
        let mut calls = 0usize;
        let err = batch
            .send_with(
                &socket,
                Transmit {
                    destination,
                    ecn: None,
                    contents: &payload,
                    segment_size: Some(64),
                    src_ip: None,
                },
                |_, tx| {
                    calls += 1;
                    assert_eq!(tx.segment_size, Some(64));
                    Err(io::ErrorKind::WouldBlock.into())
                },
            )
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(calls, 1, "GSO WouldBlock must not split into single sends");
        assert_eq!(
            batch.max_segments(),
            initial_segments,
            "WouldBlock must not latch GSO off"
        );
        assert_eq!(
            socket
                .try_io(Interest::WRITABLE, || Ok(()))
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock,
            "Tokio WRITABLE readiness must be cleared on GSO WouldBlock"
        );
    }

    #[tokio::test]
    async fn fallback_loop_wouldblock_clears_readiness_on_first_and_later_segments() {
        let batch = BatchIo::new(false, true, 1400, false).unwrap();
        // Exceed MAX_GSO_WIRE_LEN so BatchIo enters the per-segment fallback loop.
        let payload = vec![0x55; 70_000];

        // Use a dedicated socket per subcase: simulating WouldBlock without a
        // real kernel EAGAIN clears Tokio's edge-triggered WRITABLE bit without
        // re-arming kernel EPOLLOUT on the same fd.
        let first_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = first_socket.local_addr().unwrap();
        first_socket.writable().await.unwrap();
        let mut first_calls = 0usize;
        let err = batch
            .send_with(
                &first_socket,
                Transmit {
                    destination,
                    ecn: None,
                    contents: &payload,
                    segment_size: Some(30_000),
                    src_ip: None,
                },
                |_, tx| {
                    first_calls += 1;
                    assert_eq!(tx.segment_size, None);
                    Err(io::ErrorKind::WouldBlock.into())
                },
            )
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(first_calls, 1);
        assert_eq!(
            first_socket
                .try_io(Interest::WRITABLE, || Ok(()))
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock,
            "i == 0 WouldBlock must clear Tokio WRITABLE readiness"
        );

        let later_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = later_socket.local_addr().unwrap();
        later_socket.writable().await.unwrap();
        let mut later_calls = 0usize;
        let submitted = batch
            .send_with(
                &later_socket,
                Transmit {
                    destination,
                    ecn: None,
                    contents: &payload,
                    segment_size: Some(30_000),
                    src_ip: None,
                },
                |_, tx| {
                    later_calls += 1;
                    assert_eq!(tx.segment_size, None);
                    if later_calls == 1 {
                        Ok(true)
                    } else {
                        Err(io::ErrorKind::WouldBlock.into())
                    }
                },
            )
            .unwrap();
        assert!(
            !submitted,
            "i >= 1 WouldBlock must report partial submission"
        );
        assert_eq!(later_calls, 2);
        assert_eq!(
            later_socket
                .try_io(Interest::WRITABLE, || Ok(()))
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock,
            "i >= 1 WouldBlock must still clear Tokio WRITABLE readiness"
        );
    }

    #[tokio::test]
    async fn gso_failure_latches_segments_to_one_and_delivers_batch_via_fallback() {
        let batch = BatchIo::new(false, true, 1400, false).unwrap();
        if batch.max_segments() <= 1 {
            return;
        }
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = socket.local_addr().unwrap();
        let payload = [0x33; 128];

        socket.writable().await.unwrap();
        let mut seen_segments = Vec::new();
        let submitted = batch
            .send_with(
                &socket,
                Transmit {
                    destination,
                    ecn: None,
                    contents: &payload,
                    segment_size: Some(64),
                    src_ip: None,
                },
                |_, tx| {
                    seen_segments.push((tx.segment_size, tx.contents.len()));
                    // Simulate send_with_status returning Ok(false) on GSO EMSGSIZE/EIO/EINVAL.
                    Ok(tx.segment_size.is_none())
                },
            )
            .unwrap();
        assert!(submitted);
        assert_eq!(seen_segments, vec![(Some(64), 128), (None, 64), (None, 64)]);
        assert_eq!(batch.max_segments(), 1, "GSO failure must latch segments=1");

        // Subsequent batches skip GSO entirely and send single segments directly.
        socket.writable().await.unwrap();
        let mut second_segments = Vec::new();
        let submitted = batch
            .send_with(
                &socket,
                Transmit {
                    destination,
                    ecn: None,
                    contents: &payload,
                    segment_size: Some(64),
                    src_ip: None,
                },
                |_, tx| {
                    second_segments.push((tx.segment_size, tx.contents.len()));
                    Ok(true)
                },
            )
            .unwrap();
        assert!(submitted);
        assert_eq!(second_segments, vec![(None, 64), (None, 64)]);
    }
}
