use super::{PacketSlots, ReceivedBatch};
use crate::proxy::{addr, uot::AddrFraming};
use bytes::{Buf, BufMut, BytesMut};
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
                    if self.buffered.is_empty() && !self.buffered.try_reclaim(1) {
                        let mut first = [0];
                        ready!(std::pin::pin!(self.stream.read_exact(&mut first)).poll(cx))?;
                        self.buffered.reserve(1024);
                        self.buffered.put_u8(first[0]);
                    } else {
                        // The u16 length and bounded SOCKS address cap the incomplete prefix.
                        if self.buffered.len() == self.buffered.capacity() {
                            self.buffered
                                .reserve(self.buffered.len().clamp(1024, 32 << 10));
                        }
                        let mut out = (&mut self.buffered).limit(32 << 10);
                        if ready!(std::pin::pin!(self.stream.read_buf(&mut out)).poll(cx))? == 0 {
                            return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                        }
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
