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

// Never queue slices of this window: a single stalled byte could pin a whole slab.
const SMALL: usize = 16 << 10;
const BULK: usize = 64 << 10;

pub(in crate::proxy) struct MuxReader<R> {
    stream: R,
    buf: BytesMut,
    pos: usize,
    bulk: bool,
    streak: bool,
    exact: bool,
    lookahead: Option<usize>,
}

pub(in crate::proxy) fn mux_reader<R>(stream: R) -> MuxReader<R> {
    MuxReader {
        stream,
        buf: BytesMut::new(),
        pos: 0,
        bulk: false,
        streak: false,
        exact: false,
        lookahead: None,
    }
}

// A parked session owns no bulk window. Reuse across wakeups on this worker.
thread_local! {
    static WINDOW: std::cell::RefCell<Vec<BytesMut>> = const {std::cell::RefCell::new(Vec::new())};
}

impl<R> MuxReader<R> {
    // Coalesce commands and short frames after a bulk body without copying
    // the next bulk payload through an entire read-ahead window.
    pub(in crate::proxy) fn tcp_header(&mut self, window: usize) {
        self.lookahead = self.exact.then_some(window);
        self.exact = false;
    }

    pub(in crate::proxy) fn tcp_body(&mut self, len: usize) {
        self.lookahead = None;
        self.exact = len >= SMALL;
    }

    fn park_bulk(&mut self) {
        if self.buf.capacity() == BULK {
            let buf = std::mem::take(&mut self.buf);
            WINDOW.with_borrow_mut(|pool| {
                if pool.len() < 4 {
                    pool.push(buf);
                }
            });
        }
    }

    pub(in crate::proxy) fn buffer(&self) -> &[u8] {
        &self.buf[self.pos..]
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for MuxReader<R> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        dst: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.buffer().is_empty() {
            let size = if this.bulk { BULK } else { SMALL };
            this.pos = 0;
            this.buf.clear();
            // A frame-sized destination already owns the exact body storage.
            if this.exact || dst.remaining() >= SMALL {
                let poll = std::pin::Pin::new(&mut this.stream).poll_read(cx, dst);
                if poll.is_pending() {
                    this.park_bulk();
                }
                return poll;
            }
            if this.buf.capacity() != size {
                this.park_bulk();
                this.buf = if size == BULK {
                    WINDOW.with_borrow_mut(Vec::pop).unwrap_or_default()
                } else {
                    BytesMut::new()
                };
                this.buf.reserve(size);
            }
            let limit = this.lookahead.unwrap_or(size);
            let mut window = (&mut this.buf).limit(limit);
            let poll = std::pin::pin!(this.stream.read_buf(&mut window)).poll(cx);
            if poll.is_pending() && size == BULK {
                this.park_bulk();
            }
            let n = ready!(poll)?;
            this.lookahead = None;
            // Two full windows promote. One short TLS drain can just be a
            // record boundary; demote only after a second short refill.
            let saturated = n >= SMALL;
            if saturated == this.bulk {
                this.streak = false;
            } else if this.streak {
                this.bulk = saturated;
                this.streak = false;
            } else {
                this.streak = true;
            }
        }
        let n = dst.remaining().min(this.buffer().len());
        dst.put_slice(&this.buffer()[..n]);
        this.pos += n;
        if !this.bulk && this.buf.capacity() == BULK && this.buffer().is_empty() {
            this.pos = 0;
            this.buf.clear();
            this.park_bulk();
            this.buf = BytesMut::with_capacity(SMALL);
        }
        Poll::Ready(Ok(()))
    }
}

/// Limit each read to this frame even if the allocator provides extra capacity.
#[cfg(any(test, feature = "rprx"))]
pub(in crate::proxy) async fn read_body<R>(
    reader: &mut R,
    len: usize,
    eof: &'static str,
) -> io::Result<bytes::Bytes>
where
    R: AsyncReadExt + Unpin,
{
    read_body_into(reader, len, eof, BytesMut::with_capacity(len))
        .await
        .map(BytesMut::freeze)
}

pub(in crate::proxy) async fn read_body_into<R: AsyncRead + Unpin>(
    reader: &mut R,
    len: usize,
    eof: &'static str,
    mut body: BytesMut,
) -> io::Result<BytesMut> {
    debug_assert!(body.is_empty());
    while body.len() < len {
        let remaining = len - body.len();
        let n = reader.read_buf(&mut (&mut body).limit(remaining)).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, eof));
        }
    }
    Ok(body)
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

#[cfg(test)]
#[tokio::test]
async fn mux_promotes_full_windows_without_hiding_truncation() {
    use std::sync::atomic::Ordering;
    let input: Vec<_> = (0..(1 << 20) + 3).map(|i| (i % 251) as u8).collect();
    let (inner, stats) = crate::test_support::stream_frame::observed_read(&input[..]);
    let mut reader = mux_reader(inner);
    for chunk in input[..1 << 20].chunks(1024) {
        let mut data = [0; 1024];
        reader.read_exact(&mut data).await.unwrap();
        assert_eq!(data, chunk);
    }
    let polls = stats.polls.load(Ordering::Relaxed);
    let max = stats.largest_offer.load(Ordering::Relaxed);
    assert_eq!(
        read_body(&mut reader, 4, "short").await.unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    assert_eq!(max, 65536);
    assert!(polls <= 19);
}

#[cfg(test)]
#[tokio::test]
async fn mux_reader_releases_drained_bulk_window_on_pending() {
    use tokio::io::AsyncWriteExt;
    let (stream, mut peer) = tokio::io::duplex(128 << 10);
    let mut reader = mux_reader(stream);
    assert_eq!(reader.buf.capacity(), 0);
    peer.write_all(&vec![1; 2 * SMALL + BULK]).await.unwrap();
    let mut dst = [0; 1024];
    for cap in [SMALL, SMALL, BULK] {
        for _ in 0..cap / 1024 {
            reader.read_exact(&mut dst).await.unwrap();
            assert_eq!(reader.buf.capacity(), cap);
        }
    }
    assert!(futures_util::poll!(std::pin::pin!(reader.read_u8())).is_pending());
    assert_eq!(reader.buf.capacity(), 0);
    for size in [BULK, SMALL] {
        peer.write_all(b"x").await.unwrap();
        assert_eq!(reader.read_u8().await.unwrap(), b'x');
        assert_eq!(reader.buf.capacity(), size);
    }
    assert_eq!(reader.buf.capacity(), SMALL);
}

#[cfg(test)]
#[tokio::test]
async fn parked_mux_readers_share_four_reusable_windows() {
    use tokio::io::AsyncWriteExt;
    let input = vec![9; 2 * SMALL + BULK];
    let mut streams = Vec::new();
    let mut windows = Vec::new();
    let mut chunk = [0; 4096];
    for _ in 0..4 {
        let (mut tx, rx) = tokio::io::duplex(input.len());
        let mut read = mux_reader(rx);
        tx.write_all(&input).await.unwrap();
        for _ in input.chunks(chunk.len()) {
            read.read_exact(&mut chunk).await.unwrap();
        }
        assert_eq!(read.buf.capacity(), BULK);
        windows.push(read.buf.as_ptr());
        streams.push((tx, read));
    }
    for _ in 0..6 {
        for (_, read) in &mut streams {
            assert!(futures_util::poll!(std::pin::pin!(read.read_u8())).is_pending());
            assert_eq!(read.buf.capacity(), 0);
        }
        for (tx, read) in &mut streams {
            tx.write_all(&input[..BULK]).await.unwrap();
            for _ in input[..BULK].chunks(chunk.len()) {
                read.read_exact(&mut chunk).await.unwrap();
            }
            assert_eq!(read.buf.capacity(), BULK);
            assert!(windows.contains(&read.buf.as_ptr()));
        }
    }

    for (_, read) in &mut streams {
        assert!(futures_util::poll!(std::pin::pin!(read.read_u8())).is_pending());
    }
    assert_eq!(WINDOW.with_borrow(Vec::len), 4);
}

#[cfg(test)]
#[tokio::test]
async fn one_short_refill_preserves_the_bulk_mux_window() {
    use tokio::io::AsyncWriteExt;
    let (stream, mut peer) = tokio::io::duplex(128 << 10);
    let mut reader = mux_reader(stream);
    let mut chunk = [0; 4096];
    for size in [SMALL, SMALL, BULK, chunk.len(), BULK] {
        peer.write_all(&vec![3; size]).await.unwrap();
        reader.read_exact(&mut chunk).await.unwrap();
        assert_eq!(reader.buffer().len(), size - chunk.len());
        for _ in 1..size / chunk.len() {
            reader.read_exact(&mut chunk).await.unwrap();
        }
    }
    let mut dst = vec![0; BULK];
    assert!(futures_util::poll!(std::pin::pin!(reader.read(&mut dst))).is_pending());
    assert_eq!(reader.buf.capacity(), 0);
}
