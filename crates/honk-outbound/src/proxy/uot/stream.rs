use crate::proxy::uot::{
    AddrFrame, AddrFraming, FrameBounds, MAX_PACKET_SIZE, copy_frame, release_drained_jumbo,
};
use crate::proxy::{
    AsyncReadWrite, FramePoison, MultiTargetTransport, PacketSend, PacketSlots, PacketTransport,
    RecvUdpFuture, SendUdpFuture, chain::UdpExit, packet::frame_storage,
};
use bytes::{BufMut, BytesMut};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::{io, net::SocketAddr};

const MAX_BUFFERED_BYTES: usize = 2 * (2 + MAX_PACKET_SIZE);
/// ATYP + length + 255-byte domain + port: the widest per-datagram address.
pub(crate) const MAX_ADDR_LEN: usize = 1 + 1 + u8::MAX as usize + 2;
const MAX_ADDR_BUFFERED_BYTES: usize = 2 * (MAX_ADDR_LEN + 2 + MAX_PACKET_SIZE);

/// Bounds of one connected `[u16 length][payload]` frame.
fn connected_frame_bounds(data: &[u8]) -> Option<FrameBounds> {
    if data.len() < 2 {
        return None;
    }
    let frame_end = 2 + usize::from(u16::from_be_bytes([data[0], data[1]]));
    (data.len() >= frame_end).then_some(FrameBounds {
        payload_start: 2,
        frame_end,
    })
}

async fn refill(
    buffered: &mut BytesMut,
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
    max: usize,
) -> io::Result<()> {
    use tokio::io::AsyncReadExt;
    let n = max.saturating_sub(buffered.len()).min(16 * 1024);
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            super::UotFramingError("UoT stream frame exceeds buffer limit"),
        ));
    }
    let got = if buffered.is_empty() && !buffered.try_reclaim(1) {
        // Don't allocate for a reader parked before its first frame. This byte is framing, never payload.
        let mut first = [0];
        let got = stream.read(&mut first).await?;
        if got != 0 {
            buffered.reserve(1024.min(n));
            buffered.put_u8(first[0]);
        }
        got
    } else {
        if buffered.capacity() == buffered.len() {
            buffered.reserve(n.min(buffered.len().max(1024)));
        }
        stream.read_buf(&mut (&mut *buffered).limit(n)).await?
    };
    if got == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "packet stream closed",
        ));
    }
    Ok(())
}

#[derive(Default)]
pub(crate) struct Decoder {
    pub(in crate::proxy) buffered: BytesMut,
}

impl Decoder {
    pub(crate) async fn read_packet(
        &mut self,
        stream: &mut (impl tokio::io::AsyncRead + Unpin),
        output: &mut [u8],
    ) -> io::Result<usize> {
        loop {
            if let Some(size) = self.next_packet(output)? {
                release_drained_jumbo(&mut self.buffered);
                return Ok(size);
            }
            refill(&mut self.buffered, stream, MAX_BUFFERED_BYTES).await?;
        }
    }

    #[cfg(test)]
    pub(crate) fn push(&mut self, data: &[u8]) -> io::Result<()> {
        if self.buffered.len().saturating_add(data.len()) > MAX_BUFFERED_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                super::UotFramingError("UoT stream frame exceeds buffer limit"),
            ));
        }
        self.buffered.extend_from_slice(data);
        Ok(())
    }

    pub(crate) fn next_packet(&mut self, output: &mut [u8]) -> io::Result<Option<usize>> {
        let Some(frame) = connected_frame_bounds(&self.buffered) else {
            return Ok(None);
        };
        copy_frame(&mut self.buffered, frame, output).map(Some)
    }
}

pub(crate) struct AddrDecoder {
    pub(crate) buffered: BytesMut,
    framing: AddrFraming,
}

impl AddrDecoder {
    pub(crate) fn new(framing: AddrFraming) -> Self {
        Self {
            buffered: BytesMut::new(),
            framing,
        }
    }

    pub(crate) async fn read_packet(
        &mut self,
        stream: &mut (impl tokio::io::AsyncRead + Unpin),
        output: &mut [u8],
        target: SocketAddr,
        domain: crate::proxy::addr::ReplyDomain<'_>,
    ) -> io::Result<(usize, SocketAddr)> {
        loop {
            if let Some(frame) = self.next_packet(output, target, domain)? {
                release_drained_jumbo(&mut self.buffered);
                if let Some(packet) = frame.packet {
                    return Ok(packet);
                }
            } else {
                refill(&mut self.buffered, stream, MAX_ADDR_BUFFERED_BYTES).await?;
            }
        }
    }

    pub(crate) fn push(&mut self, data: &[u8]) -> io::Result<()> {
        if self.buffered.len().saturating_add(data.len()) > MAX_ADDR_BUFFERED_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                super::UotFramingError("UoT stream frame exceeds buffer limit"),
            ));
        }
        self.buffered.extend_from_slice(data);
        Ok(())
    }

    pub(crate) fn next_packet(
        &mut self,
        output: &mut [u8],
        target: SocketAddr,
        target_domain: crate::proxy::addr::ReplyDomain<'_>,
    ) -> io::Result<Option<AddrFrame>> {
        self.framing
            .take_frame(&mut self.buffered, output, target, target_domain)
    }
}

type Reader = tokio::io::ReadHalf<Box<dyn AsyncReadWrite>>;

struct PacketWriter {
    stream: tokio::io::WriteHalf<Box<dyn AsyncReadWrite>>,
    /// UoT request, sent in front of the first datagram.
    setup: Option<bytes::Bytes>,
    scratch: Vec<u8>,
}

/// A single writer declares one frame before handing over its first byte.
/// Until flush completes no second frame can enter the relay duplex.
pub(in crate::proxy) struct FrameBudget {
    pub(in crate::proxy) remaining: AtomicUsize,
    pub(in crate::proxy) declared: AtomicUsize,
}

impl FrameBudget {
    pub(in crate::proxy) fn new(bytes: usize) -> Self {
        Self {
            remaining: bytes.into(),
            declared: 0.into(),
        }
    }

    fn declare(&self, size: usize) -> io::Result<()> {
        if size > self.remaining.load(Ordering::Acquire) {
            self.remaining.store(0, Ordering::Release);
            return Err(crate::proxy::source_drained());
        }
        self.declared.store(size, Ordering::Release);
        Ok(())
    }
}

/// Non-connect UoT v2 over a TCP command stream: the request names the
/// first destination, then every datagram in both directions carries its own
/// address, so one stream serves all destinations of a client source and
/// replies keep their real source. The request and first datagram share one
/// write; the open-time target is the default for ordinary sends and the only
/// domain a reply source may project back to.
pub(crate) struct StreamUotTransport {
    reader: tokio::sync::Mutex<(Reader, AddrDecoder)>,
    backlog: AtomicBool,
    writer: tokio::sync::Mutex<PacketWriter>,
    poison: FramePoison,
    target: SocketAddr,
    target_domain: Option<Box<str>>,
    reply_ports: crate::proxy::addr::ReplyPorts,
    tls_handoff: Option<bool>,
    exit: Option<UdpExit>,
    budget: Option<Arc<FrameBudget>>,
}

impl StreamUotTransport {
    pub(in crate::proxy) fn new(
        stream: Box<dyn AsyncReadWrite>,
        target: SocketAddr,
        target_domain: Option<Box<str>>,
        request: bytes::Bytes,
        tls_handoff: Option<bool>,
    ) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            reader: tokio::sync::Mutex::new((reader, AddrDecoder::new(AddrFraming::UOT_V1))),
            backlog: AtomicBool::new(false),
            writer: tokio::sync::Mutex::new(PacketWriter {
                stream: writer,
                setup: Some(request),
                scratch: Vec::new(),
            }),
            poison: FramePoison::default(),
            target,
            target_domain,
            reply_ports: Default::default(),
            tls_handoff,
            exit: None,
            budget: None,
        }
    }

    pub(in crate::proxy) fn bounded(
        mut self,
        budget: Arc<FrameBudget>,
        exit: Option<UdpExit>,
    ) -> Self {
        self.budget = Some(budget);
        self.exit = exit;
        self
    }

    fn locate(&self, error: io::Error) -> io::Error {
        if let Some(exit) = self.exit
            && error
                .get_ref()
                .is_some_and(|e| e.is::<super::UotFramingError>())
        {
            let cause = io::Error::new(error.kind(), crate::proxy::NodeFailure(error.into()));
            return crate::proxy::HopIoFailure::io(exit.index, cause, false);
        }
        error
    }

    /// All sends serialize here so a withdrawn first send leaves setup for the next view.
    async fn send_inner(
        &self,
        target: SocketAddr,
        domain: Option<&str>,
        data: &[u8],
        confirmed: bool,
        admitted: Option<&AtomicBool>,
        current: Option<&(dyn Fn() -> bool + Send + Sync)>,
    ) -> std::io::Result<()> {
        let mut writer = self.writer.lock().await;
        let PacketWriter {
            stream,
            setup,
            scratch,
        } = &mut *writer;
        let prefix = setup.as_deref().unwrap_or_default();
        let size = AddrFraming::packet_len(target, domain, data, MAX_PACKET_SIZE)?;
        if let Some(budget) = &self.budget {
            self.poison.check()?;
            if current.is_some_and(|live| !live()) {
                return Err(crate::proxy::PacketRejection::Cancelled.into());
            }
            budget.declare(prefix.len() + size)?;
        }
        let mut jumbo = Vec::new();
        let frame = frame_storage(scratch, &mut jumbo, prefix.len() + size);
        frame.extend_from_slice(prefix);
        AddrFraming::UOT_V1.put_packet(frame, target, domain, data);
        self.poison
            .write_frame(stream, frame, admitted, self.tls_handoff, current)
            .await?;
        if confirmed {
            crate::runtime::flow_observation::milestone(
                crate::runtime::flow_observation::Milestone::TargetRequestSent,
            );
        }
        *setup = None;
        Ok(())
    }
}

impl std::fmt::Debug for StreamUotTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamUotTransport")
            .field("target", &self.target)
            .finish_non_exhaustive()
    }
}

impl PacketTransport for StreamUotTransport {
    fn multi_target(&self) -> Option<&dyn crate::proxy::MultiTargetTransport> {
        Some(self)
    }

    fn relay_addr(&self) -> SocketAddr {
        self.target
    }

    fn allows_full_cone_replies(&self) -> bool {
        true
    }

    fn start_send<'a>(&'a self, send: PacketSend<'a>) -> SendUdpFuture<'a> {
        if let Some(reason) = send.refusal(
            (send.destination.is_some() || self.budget.is_some()) && self.tls_handoff.is_some(),
        ) {
            return SendUdpFuture::Rejected(reason);
        }
        let (target, domain) = send.target(self.target, self.target_domain.as_deref());
        let domain = crate::proxy::addr::dialed_name(self.target_domain.as_deref(), domain);
        SendUdpFuture::stateful(self.send_inner(
            target,
            domain,
            send.data,
            send.confirmed,
            send.admitted,
            send.current,
        ))
    }

    fn receive<'a>(&'a self, mut slots: PacketSlots<'a>) -> RecvUdpFuture<'a> {
        RecvUdpFuture::new(async move {
            let (first, rest) = slots.split()?;
            let mut reader = self.reader.lock().await;
            let (stream, decoder) = &mut *reader;
            let domain = self.reply_ports.bind(self.target_domain.as_deref());
            let result = std::future::poll_fn(|cx| {
                // A refill consumes bytes into the persistent decoder before it can return Pending.
                std::pin::pin!(decoder.read_packet(stream, first, self.target, domain)).poll(cx)
            })
            .await
            .and_then(|(len, peer)| {
                let mut filled = 0;
                AddrFraming::UOT_V1.drain_tail(
                    &mut decoder.buffered,
                    rest,
                    &mut filled,
                    self.target,
                    domain,
                    |_| Ok(()),
                )?;
                Ok((1 + filled, (len, peer)))
            });
            release_drained_jumbo(&mut decoder.buffered);
            self.backlog
                .store(!decoder.buffered.is_empty(), Ordering::Release);
            let (count, packet) = result.map_err(|e| self.locate(e))?;
            slots.filled(packet);
            Ok((count, Some(packet)))
        })
    }

    fn receive_backlog(&self) -> bool {
        self.backlog.load(Ordering::Acquire)
    }
}

impl MultiTargetTransport for StreamUotTransport {
    fn enable_dialed_domain_reply_ports(&self) {
        self.reply_ports.enable();
    }

    fn budget_exhausted(&self) -> bool {
        self.budget
            .as_ref()
            .is_some_and(|b| b.remaining.load(Ordering::Acquire) == 0)
    }

    fn frame_stream_torn(&self) -> bool {
        self.poison.is_set()
    }
}

#[cfg(test)]
#[tokio::test]
async fn addressed_uot_batch_preserves_short_tail_and_backlog() {
    use crate::proxy::DatagramSlot;
    use tokio::io::AsyncWriteExt;
    let (client, mut server) = tokio::io::duplex(1024);
    let peer = "192.0.2.1:53".parse().unwrap();
    let udp = StreamUotTransport::new(Box::new(client), peer, None, bytes::Bytes::new(), None);
    for byte in 1..=4 {
        server
            .write_all(&[0, 192, 0, 2, 1, 0, 53, 0, 1, byte])
            .await
            .unwrap();
    }
    let mut slots = [DatagramSlot::new(1), DatagramSlot::new(0)];
    assert_eq!(udp.recv_packets(&mut slots).await.unwrap(), 1);
    assert_eq!(slots[0].take_packet().unwrap(), Some((&[1][..], peer)));
    assert!(udp.receive_backlog());
    slots[1] = DatagramSlot::new(1);
    assert_eq!(udp.recv_packets(&mut slots).await.unwrap(), 2);
    for (slot, byte) in slots.iter_mut().zip([2, 3]) {
        assert_eq!(slot.take_packet().unwrap(), Some((&[byte][..], peer)));
    }
    let mut last = [0];
    assert_eq!(udp.recv_packet(&mut last).await.unwrap(), (1, peer));
    assert_eq!(last, [4]);
    assert!(!udp.receive_backlog());
}

#[cfg(test)]
pub(crate) fn encode_packet(data: &[u8], max_payload: usize) -> io::Result<bytes::Bytes> {
    crate::proxy::uot::validate_packet_len(data, max_payload)?;
    let mut frame = BytesMut::with_capacity(2 + data.len());
    frame.put_u16(data.len() as u16);
    frame.extend_from_slice(data);
    Ok(frame.freeze())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn refill_targets_decoder_backing() {
        use crate::test_support::stream_frame::observed_read;
        use std::sync::atomic::Ordering::Relaxed;
        let mut native = Decoder {
            buffered: BytesMut::with_capacity(1024),
        };
        let dst = native.buffered.as_ptr() as usize;
        let (mut reader, reads) = observed_read(b"\0\x03dns".as_slice());
        let mut out = [0; 3];
        assert_eq!(native.read_packet(&mut reader, &mut out).await.unwrap(), 3);
        assert_eq!(out, *b"dns");
        assert_eq!(
            reads.last_dst.load(Relaxed),
            dst,
            "native refill copied through scratch"
        );
        let mut addressed = AddrDecoder {
            buffered: BytesMut::with_capacity(1024),
            framing: AddrFraming::UOT_V1,
        };
        let dst = addressed.buffered.as_ptr() as usize;
        let (mut reader, reads) = observed_read(b"\0\xc0\0\x02\x07\0\x35\0\x03udp".as_slice());
        let peer = "192.0.2.7:53".parse().unwrap();
        assert_eq!(
            addressed
                .read_packet(&mut reader, &mut out, peer, Default::default())
                .await
                .unwrap(),
            (3, peer)
        );
        assert_eq!(out, *b"udp");
        assert_eq!(
            reads.last_dst.load(Relaxed),
            dst,
            "addressed refill copied through scratch"
        );
    }

    #[tokio::test]
    async fn missing_frame_distinguishes_eof_from_no_space() {
        for input in [b"".as_slice(), &[0], &[0, 2, 1]] {
            let mut reader = input;
            assert_eq!(
                Decoder::default()
                    .read_packet(&mut reader, &mut [0; 8])
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::UnexpectedEof
            );
        }
        let peer = "192.0.2.10:80".parse().unwrap();
        for input in [b"".as_slice(), &[0, 1], &[0, 1, 2, 3, 4, 0, 80, 0, 2, 1]] {
            let mut reader = input;
            assert_eq!(
                AddrDecoder::new(AddrFraming::UOT_V1)
                    .read_packet(&mut reader, &mut [0; 8], peer, Default::default())
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::UnexpectedEof
            );
        }
        let mut partial = BytesMut::from(&[0][..]);
        let mut reader = b"abc".as_slice();
        assert_eq!(
            refill(&mut partial, &mut reader, 1)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(reader, b"abc");
    }

    #[test]
    fn codec_supports_full_packets_and_preserves_short_buffer_frames() {
        let payload = vec![0x5a; MAX_PACKET_SIZE];
        let frame = encode_packet(&payload, MAX_PACKET_SIZE).unwrap();
        assert!(encode_packet(&[0; 1], 0).is_err());

        let mut decoder = Decoder::default();
        decoder.push(&frame[..123]).unwrap();
        assert!(decoder.next_packet(&mut []).unwrap().is_none());
        decoder.push(&frame[123..]).unwrap();
        assert!(decoder.next_packet(&mut [0; 1]).is_err());

        let mut output = vec![0; MAX_PACKET_SIZE];
        assert_eq!(
            decoder.next_packet(&mut output).unwrap(),
            Some(MAX_PACKET_SIZE)
        );
        assert_eq!(output, payload);
    }

    #[test]
    fn decoder_preserves_coalesced_packets() {
        let mut wire = BytesMut::new();
        wire.extend_from_slice(&encode_packet(b"first", MAX_PACKET_SIZE).unwrap());
        wire.extend_from_slice(&encode_packet(b"second", MAX_PACKET_SIZE).unwrap());
        let mut decoder = Decoder::default();
        decoder.push(&wire).unwrap();
        let mut output = [0; 8];
        assert_eq!(decoder.next_packet(&mut output).unwrap(), Some(5));
        assert_eq!(&output[..5], b"first");
        assert_eq!(decoder.next_packet(&mut output).unwrap(), Some(6));
        assert_eq!(&output[..6], b"second");
    }

    #[test]
    fn v1_and_v2_share_the_bounded_codec_contract() {
        let v1 = [0x00, 1, 2, 3, 4, 0, 53, 0, 3, b'a', b'b', b'c'];
        assert!(
            AddrFraming::UOT_V1
                .frame_bounds(&v1[..11])
                .unwrap()
                .is_none()
        );
        let bounds = AddrFraming::UOT_V1.frame_bounds(&v1).unwrap().unwrap();
        assert_eq!(bounds.payload_start, 9);
        assert_eq!(bounds.frame_end, 12);
        assert!(AddrFraming::UOT_V1.frame_bounds(&[0xff]).is_err());

        let v2 = encode_packet(b"abc", MAX_PACKET_SIZE).unwrap();
        let bounds = connected_frame_bounds(&v2).unwrap();
        assert_eq!(bounds.payload_start, 2);
        assert_eq!(bounds.frame_end, 5);
    }
}
