use std::io;
use std::net::{Ipv4Addr, SocketAddr};

use bytes::{Buf, BufMut, Bytes, BytesMut};

use super::addr::{self, AtypScheme};

pub(crate) const MAGIC_ADDRESS: &str = "sp.v2.udp-over-tcp.arpa";
pub(crate) const MAX_PACKET_SIZE: usize = u16::MAX as usize;
#[cfg(any(feature = "rprx", test))]
const MAX_BUFFERED_BYTES: usize = 2 * (2 + MAX_PACKET_SIZE);
/// ATYP + length + 255-byte domain + port: the widest per-datagram address.
#[cfg(any(feature = "rprx", test))]
pub(crate) const MAX_ADDR_LEN: usize = 1 + 1 + u8::MAX as usize + 2;
#[cfg(any(feature = "rprx", test))]
const MAX_ADDR_BUFFERED_BYTES: usize = 2 * (MAX_ADDR_LEN + 2 + MAX_PACKET_SIZE);

/// Per-datagram addressed framing `[ATYP][address][port][u16 len][payload]`,
/// shared by non-connect UoT v2 (UoT v1 ATYPs: IPv4=0, IPv6=1, domain=2) and
/// sing-mux PacketAddr (SOCKS5 ATYPs). The v2 request address is SOCKS5-encoded
/// either way.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AddrFraming(AtypScheme);

impl AddrFraming {
    pub(crate) const UOT_V1: Self = Self(AtypScheme {
        ipv4: 0x00,
        domain: 0x02,
        ipv6: 0x01,
    });
    pub(crate) const SOCKS5: Self = Self(addr::ATYP_SOCKS5);

    fn header(self, data: &[u8]) -> io::Result<Option<(usize, usize)>> {
        let Some(&atyp) = data.first() else {
            return Ok(None);
        };
        let scheme = self.0;
        let address_len = if atyp == scheme.ipv4 {
            4
        } else if atyp == scheme.ipv6 {
            16
        } else if atyp == scheme.domain {
            let Some(length) = data.get(1) else {
                return Ok(None);
            };
            1 + usize::from(*length)
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid UoT packet address type",
            ));
        };
        let payload_start = 1 + address_len + 2 + 2;
        if data.len() < payload_start {
            return Ok(None);
        }
        let length_at = payload_start - 2;
        let payload_len = u16::from_be_bytes([data[length_at], data[length_at + 1]]) as usize;
        Ok(Some((payload_start, payload_len)))
    }

    pub(crate) fn frame_bounds(self, data: &[u8]) -> io::Result<Option<FrameBounds>> {
        let Some((payload_start, payload_len)) = self.header(data)? else {
            return Ok(None);
        };
        let frame_end = payload_start
            .checked_add(payload_len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid UoT datagram"))?;
        Ok((data.len() >= frame_end).then_some(FrameBounds {
            payload_start,
            frame_end,
        }))
    }

    /// Encode `prefix` (a pending request, or empty) followed by one packet
    /// into a single buffer.
    pub(crate) fn encode(
        self,
        prefix: &[u8],
        target: SocketAddr,
        target_domain: Option<&str>,
        data: &[u8],
        max_payload: usize,
    ) -> io::Result<Bytes> {
        self.encode_after(0, prefix, target, target_domain, data, max_payload)
            .map(BytesMut::freeze)
    }

    /// [`Self::encode`] after `headroom` zero bytes the caller fills with its
    /// own header, so the packet is copied once into its final buffer.
    pub(crate) fn encode_after(
        self,
        headroom: usize,
        prefix: &[u8],
        target: SocketAddr,
        target_domain: Option<&str>,
        data: &[u8],
        max_payload: usize,
    ) -> io::Result<BytesMut> {
        let len = Self::packet_len(target, target_domain, data, max_payload)?;
        let mut frame = BytesMut::with_capacity(headroom + prefix.len() + len);
        frame.put_bytes(0, headroom);
        frame.extend_from_slice(prefix);
        self.put_packet(&mut frame, target, target_domain, data);
        Ok(frame)
    }

    pub(super) fn packet_len(
        target: SocketAddr,
        target_domain: Option<&str>,
        data: &[u8],
        max_payload: usize,
    ) -> io::Result<usize> {
        validate_packet_len(data, max_payload)?;
        if target_domain
            .is_some_and(|domain| domain.is_empty() || domain.len() > usize::from(u8::MAX))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "proxy target domain must contain 1..=255 bytes",
            ));
        }
        let address_len = match (target_domain, target) {
            (Some(domain), _) => 1 + domain.len(),
            (None, SocketAddr::V4(_)) => 4,
            (None, SocketAddr::V6(_)) => 16,
        };
        Ok(1 + address_len + 2 + 2 + data.len())
    }

    pub(super) fn put_packet(
        self,
        frame: &mut impl BufMut,
        target: SocketAddr,
        target_domain: Option<&str>,
        data: &[u8],
    ) {
        let scheme = self.0;
        match (target_domain, target) {
            (Some(domain), _) => {
                frame.put_u8(scheme.domain);
                frame.put_u8(domain.len() as u8);
                frame.put_slice(domain.as_bytes());
            }
            (None, SocketAddr::V4(target)) => {
                frame.put_u8(scheme.ipv4);
                frame.put_slice(&target.ip().octets());
            }
            (None, SocketAddr::V6(target)) => {
                frame.put_u8(scheme.ipv6);
                frame.put_slice(&target.ip().octets());
            }
        }
        frame.put_u16(target.port());
        frame.put_u16(data.len() as u16);
        frame.put_slice(data);
    }

    /// Real peer of a validated frame whose bytes up to the payload are
    /// `header`. Numeric peers are returned (IPv4-mapped IPv6 as IPv4); a
    /// domain is accepted only when it is the captured `target_domain` and
    /// port, then projected to `target`. Anything else is `None`: the caller
    /// drops the frame without resolving the name.
    pub(crate) fn source(
        self,
        header: &[u8],
        target: SocketAddr,
        target_domain: Option<&str>,
    ) -> Option<SocketAddr> {
        let port_at = header.len() - 4;
        let port = u16::from_be_bytes([header[port_at], header[port_at + 1]]);
        let atyp = header[0];
        if atyp == self.0.ipv4 {
            let ip: [u8; 4] = header[1..5].try_into().ok()?;
            Some(SocketAddr::new(Ipv4Addr::from(ip).into(), port))
        } else if atyp == self.0.ipv6 {
            let ip: [u8; 16] = header[1..17].try_into().ok()?;
            Some(SocketAddr::new(
                std::net::Ipv6Addr::from(ip).to_canonical(),
                port,
            ))
        } else {
            crate::proxy::addr::dialed_domain_peer(target_domain, target, &header[2..port_at], port)
        }
    }

    /// One complete addressed frame taken off the front of `buffered`. An
    /// unknown ATYP is terminal (no derivable length). A frame whose source is
    /// unprojectable is consumed whole so the next one still decodes; a
    /// delivered frame that does not fit `output` stays buffered.
    pub(crate) fn take_frame(
        self,
        buffered: &mut BytesMut,
        output: &mut [u8],
        target: SocketAddr,
        target_domain: Option<&str>,
    ) -> io::Result<Option<AddrFrame>> {
        let Some(frame) = self.frame_bounds(buffered)? else {
            return Ok(None);
        };
        let packet = match self.source(&buffered[..frame.payload_start], target, target_domain) {
            Some(source) => Some((copy_frame(buffered, frame, output)?, source)),
            None => {
                buffered.advance(frame.frame_end);
                None
            }
        };
        Ok(Some(AddrFrame {
            wire_len: frame.frame_end,
            packet,
        }))
    }

    /// Drain after the blocking first packet. `false` means another chunk is needed.
    /// A bad header or short destination stays at the head for the next receive.
    pub(super) fn drain_tail(
        self,
        buffered: &mut BytesMut,
        slots: &mut [super::DatagramSlot],
        filled: &mut usize,
        target: SocketAddr,
        domain: Option<&str>,
        mut on_consumed: impl FnMut(usize) -> io::Result<()>,
    ) -> io::Result<bool> {
        while let Some(slot) = slots.get_mut(*filled) {
            let frame = match self.take_frame(buffered, &mut slot.wire, target, domain) {
                Ok(Some(frame)) => frame,
                Ok(None) => return Ok(false),
                Err(_) => return Ok(true),
            };
            on_consumed(frame.wire_len)?;
            if let Some((len, peer)) = frame.packet {
                slot.packet = Ok(Some((0..len, peer)));
                *filled += 1;
            }
        }
        Ok(true)
    }
}

/// `connect` is the UoT v2 `isConnect` bit: a connected stream carries bare
/// `[u16 length][payload]` packets, otherwise every packet carries its own
/// address ([`AddrFraming`]) in both directions. The request address is
/// SOCKS5-encoded either way.
pub(crate) fn request(
    connect: bool,
    target: SocketAddr,
    target_domain: Option<&str>,
) -> io::Result<Bytes> {
    let mut request = vec![u8::from(connect)];
    request.extend(addr::encode_address(target, target_domain)?);
    Ok(Bytes::from(request))
}

#[cfg(test)]
pub(crate) fn encode_packet(data: &[u8], max_payload: usize) -> io::Result<Bytes> {
    validate_packet_len(data, max_payload)?;
    let mut frame = BytesMut::with_capacity(2 + data.len());
    frame.put_u16(data.len() as u16);
    frame.extend_from_slice(data);
    Ok(frame.freeze())
}

pub(crate) fn validate_packet_len(data: &[u8], max_payload: usize) -> io::Result<()> {
    if data.len() > max_payload.min(MAX_PACKET_SIZE) {
        return Err(super::PacketRejection::InvalidSize.into());
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(crate) struct FrameBounds {
    pub(crate) payload_start: usize,
    pub(crate) frame_end: usize,
}

/// Bounds of one connected `[u16 length][payload]` frame.
#[cfg(any(feature = "rprx", test))]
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

pub(crate) fn copy_frame(
    buffered: &mut BytesMut,
    frame: FrameBounds,
    output: &mut [u8],
) -> io::Result<usize> {
    let payload_len = frame.frame_end - frame.payload_start;
    if payload_len > output.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "UoT datagram exceeds buffer",
        ));
    }
    output[..payload_len].copy_from_slice(&buffered[frame.payload_start..frame.frame_end]);
    buffered.advance(frame.frame_end);
    Ok(payload_len)
}

#[cfg(feature = "rprx")]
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
            "UoT stream frame exceeds buffer limit",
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
            "VLESS packet stream closed",
        ));
    }
    Ok(())
}

pub(super) fn release_drained_jumbo(buf: &mut BytesMut) {
    // advance() can hide a large allocation behind a small visible capacity.
    if buf.is_empty() && buf.try_reclaim(super::packet::RETAINED_FRAME_BYTES + 1) {
        *buf = BytesMut::new();
    }
}

#[cfg(any(feature = "rprx", test))]
#[derive(Default)]
pub(crate) struct Decoder {
    buffered: BytesMut,
}

#[cfg(any(feature = "rprx", test))]
impl Decoder {
    #[cfg(feature = "rprx")]
    pub(super) async fn read_packet(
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
                "UoT stream frame exceeds buffer limit",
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

/// One complete addressed frame taken off a buffer by [`AddrFraming::take_frame`].
pub(crate) struct AddrFrame {
    /// Wire bytes the frame occupied, delivered or dropped.
    pub(crate) wire_len: usize,
    /// Payload length and real peer; `None` when the source was unprojectable
    /// and the whole frame was dropped.
    pub(crate) packet: Option<(usize, SocketAddr)>,
}

#[cfg(any(feature = "rprx", test))]
pub(crate) struct AddrDecoder {
    pub(super) buffered: BytesMut,
    framing: AddrFraming,
}

#[cfg(any(feature = "rprx", test))]
impl AddrDecoder {
    pub(crate) fn new(framing: AddrFraming) -> Self {
        Self {
            buffered: BytesMut::new(),
            framing,
        }
    }

    #[cfg(feature = "rprx")]
    pub(super) async fn read_packet(
        &mut self,
        stream: &mut (impl tokio::io::AsyncRead + Unpin),
        output: &mut [u8],
        target: SocketAddr,
        domain: Option<&str>,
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
                "UoT stream frame exceeds buffer limit",
            ));
        }
        self.buffered.extend_from_slice(data);
        Ok(())
    }

    pub(crate) fn next_packet(
        &mut self,
        output: &mut [u8],
        target: SocketAddr,
        target_domain: Option<&str>,
    ) -> io::Result<Option<AddrFrame>> {
        self.framing
            .take_frame(&mut self.buffered, output, target, target_domain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "rprx")]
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
                .read_packet(&mut reader, &mut out, peer, None)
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

    #[cfg(feature = "rprx")]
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
                    .read_packet(&mut reader, &mut [0; 8], peer, None)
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
    fn request_rejects_overlong_domain() {
        let target = "127.0.0.1:53".parse().unwrap();
        assert!(request(true, target, Some(&"a".repeat(255))).is_ok());
        let error = request(true, target, Some(&"a".repeat(256))).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn request_mode_byte_and_socks_address() {
        let target = "192.0.2.7:5353".parse().unwrap();
        assert_eq!(
            request(true, target, None).unwrap().as_ref(),
            [1, 1, 192, 0, 2, 7, 0x14, 0xe9]
        );
        assert_eq!(
            request(false, target, Some("a.b")).unwrap().as_ref(),
            [0, 3, 3, b'a', b'.', b'b', 0x14, 0xe9]
        );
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
