use super::{PacketSlots, ReceivedBatch};
use crate::proxy::{addr, uot::AddrFraming};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use std::task::{Context, Poll, ready};
use std::{io, net::SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt};

/// Both protocols use a SOCKS address and big-endian length. Trojan additionally validates CRLF.
pub(in crate::proxy) struct SocksFrames<R> {
    stream: R,
    buffered: BytesMut,
}

impl<R: AsyncRead + Unpin> SocksFrames<R> {
    pub(in crate::proxy) fn new(stream: R, capacity: usize) -> Self {
        Self {
            stream,
            buffered: BytesMut::with_capacity(capacity),
        }
    }

    pub(in crate::proxy) fn backlog(&self) -> bool {
        !self.buffered.is_empty()
    }

    pub(in crate::proxy) fn poll_recv_batch<const CRLF: bool>(
        &mut self,
        cx: &mut Context<'_>,
        slots: &mut PacketSlots<'_>,
        target: SocketAddr,
        name: addr::ReplyDomain<'_>,
        framing_error: impl Fn(io::Error) -> io::Error,
    ) -> Poll<io::Result<ReceivedBatch>> {
        if slots.len() == 0 {
            return Poll::Ready(Err(io::ErrorKind::InvalidInput.into()));
        }
        let mut filled = 0;
        let mut first = None;
        loop {
            let wire = self.buffered.as_ref();
            let frame = (|| {
                let Some(&atyp) = wire.first() else {
                    return Ok(None);
                };
                let Some((head, len)) = AddrFraming::SOCKS5.header(wire).map_err(|_| {
                    framing_error(io::Error::new(
                        io::ErrorKind::InvalidData,
                        addr::UnknownReplyAddressType(atyp),
                    ))
                })?
                else {
                    return Ok(None);
                };
                let start = head + if CRLF { 2 } else { 0 };
                if CRLF && wire.len() >= start && &wire[head..start] != b"\r\n" {
                    return Err(framing_error(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid trojan udp frame delimiter",
                    )));
                }
                let end = start + len;
                Ok((wire.len() >= end).then(|| {
                    (
                        start..end,
                        AddrFraming::SOCKS5.source(&wire[..head], target, name),
                    )
                }))
            })();
            let (range, peer) = match frame {
                Ok(Some(frame)) => frame,
                Ok(None) if filled != 0 => break,
                Ok(None) => {
                    if ready!(poll_refill(
                        cx,
                        &mut self.stream,
                        &mut self.buffered,
                        32 << 10
                    ))? == 0
                    {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    continue;
                }
                Err(_) if filled != 0 => break,
                Err(error) => return Poll::Ready(Err(error)),
            };
            let end = range.end;
            let mut short = false;
            if let Some(peer) = peer {
                let len = range.len();
                let dst = match slots {
                    PacketSlots::One(buf) => &mut **buf,
                    PacketSlots::Batch(slots) => &mut slots[filled].wire[..],
                };
                if len > dst.len() {
                    if filled != 0 {
                        break;
                    }
                    short = true;
                } else {
                    dst[..len].copy_from_slice(&wire[range]);
                    if let PacketSlots::Batch(slots) = slots {
                        slots[filled].packet = Ok(Some((0..len, peer)));
                    }
                    first.get_or_insert((len, peer));
                    filled += 1;
                }
            }
            self.buffered.advance(end);
            if !CRLF {
                crate::proxy::uot::release_drained_jumbo(&mut self.buffered);
            }
            if short {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "UDP frame exceeds receive buffer",
                )));
            }
            if filled == slots.len() {
                break;
            }
        }
        Poll::Ready(Ok((filled, first)))
    }
}

// One plaintext window per physical mux, never per logical stream. Do not
// queue slices of this window: a single stalled byte could pin a whole slab.
pub(in crate::proxy) fn mux_reader<R: AsyncRead>(stream: R) -> tokio::io::BufReader<R> {
    tokio::io::BufReader::with_capacity(16 << 10, stream)
}

/// Limit each read to this frame even if the allocator provides extra capacity.
pub(in crate::proxy) async fn read_body<R>(
    reader: &mut R,
    len: usize,
    eof: &'static str,
) -> io::Result<Bytes>
where
    R: AsyncReadExt + Unpin,
{
    let mut body = BytesMut::with_capacity(len);
    while body.len() < len {
        let remaining = len - body.len();
        let n = reader.read_buf(&mut (&mut body).limit(remaining)).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, eof));
        }
    }
    Ok(body.freeze())
}

// Keep parked decoders allocation-free. The temporary belongs to this poll,
// never to a suspended future. Refill directly into retained space thereafter.
pub(in crate::proxy) fn poll_refill<R: AsyncRead + Unpin>(
    cx: &mut Context<'_>,
    stream: &mut R,
    buffered: &mut BytesMut,
    limit: usize,
) -> Poll<io::Result<usize>> {
    if buffered.is_empty() && !buffered.try_reclaim(1024) {
        let mut scratch = [std::mem::MaybeUninit::uninit(); 4096];
        let mut dst = tokio::io::ReadBuf::uninit(&mut scratch[..limit.min(4096)]);
        ready!(std::pin::Pin::new(stream).poll_read(cx, &mut dst))?;
        let data = dst.filled();
        if !data.is_empty() {
            buffered.reserve(limit.min(4096));
            buffered.extend_from_slice(data);
        }
        return Poll::Ready(Ok(data.len()));
    }
    if buffered.capacity() == buffered.len() {
        buffered.reserve(limit.min(buffered.len().max(1024)));
    }
    let mut out = buffered.limit(limit);
    std::pin::pin!(stream.read_buf(&mut out)).poll(cx)
}

#[cfg(test)]
#[tokio::test]
async fn socks_burst_reclaims_without_a_one_byte_probe() {
    use std::sync::atomic::Ordering;
    let peer = "127.0.0.1:53".parse().unwrap();
    let mut wire = Vec::new();
    for i in 0..8 {
        wire.extend_from_slice(&[1, 127, 0, 0, 1, 0, 53, 0, 1, 13, 10, i]);
    }
    wire.extend_from_slice(&[1, 127]);
    let (reader, stats) = crate::test_support::stream_frame::observed_read(&wire[..]);
    let mut frames = SocksFrames::new(reader, 0);
    let mut slots: Vec<_> = (0..8).map(|_| super::DatagramSlot::new(8)).collect();
    let mut read = |cx: &mut Context<'_>, slots: &mut [super::DatagramSlot]| {
        frames.poll_recv_batch::<true>(
            cx,
            &mut PacketSlots::Batch(slots),
            peer,
            addr::ReplyDomain {
                name: None,
                hopping: false,
            },
            |e| e,
        )
    };
    assert_eq!(
        std::future::poll_fn(|cx| read(cx, &mut slots))
            .await
            .unwrap()
            .0,
        8
    );
    assert_eq!(
        stats.polls.load(Ordering::Relaxed),
        1,
        "one carrier poll for eight frames"
    );
    for (i, slot) in slots.iter_mut().enumerate() {
        assert_eq!(slot.take_packet().unwrap().unwrap(), (&[i as u8][..], peer));
    }
    assert_eq!(
        std::future::poll_fn(|cx| read(cx, &mut slots))
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::UnexpectedEof
    );
}

#[cfg(test)]
#[tokio::test]
async fn small_refill_limits_read_and_initial_reservation() {
    let mut input = &[42; 128][..];
    let mut buf = BytesMut::new();
    let n = std::future::poll_fn(|cx| poll_refill(cx, &mut input, &mut buf, 64))
        .await
        .unwrap();
    assert_eq!(n, 64);
    assert_eq!(input.len(), 64);
    assert_eq!(
        buf.capacity(),
        64,
        "initial capacity must respect the refill limit"
    );
}
