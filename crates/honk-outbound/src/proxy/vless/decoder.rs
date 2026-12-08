use crate::proxy::uot::{
    AddrFrame, AddrFraming, FrameBounds, MAX_PACKET_SIZE, copy_frame, release_drained_jumbo,
};
use bytes::{BufMut, BytesMut};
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

#[derive(Default)]
pub(crate) struct Decoder {
    pub(super) buffered: BytesMut,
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
        target_domain: crate::proxy::addr::ReplyDomain<'_>,
    ) -> io::Result<Option<AddrFrame>> {
        self.framing
            .take_frame(&mut self.buffered, output, target, target_domain)
    }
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
