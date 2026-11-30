use super::*;
use crate::relay::DownloadSink;

// The return mailbox is included in Wire's grant. This charge owns the backing, Chunk and the
// additional unpublished handle kept by the relay future; it follows the box through the ring.
pub(in crate::control) const LOOKAHEAD_MEMORY: usize =
    SMALL_CHUNK + size_of::<Chunk>() + size_of::<Option<Box<Chunk>>>();

pub(super) enum Lookahead {
    Closed,
    InFlight,
    Available(Box<Chunk>),
}

impl Wire {
    fn take_lookahead(&self) -> Option<Box<Chunk>> {
        let mut spare = self.lookahead.lock();
        if !matches!(*spare, Lookahead::Available(_)) {
            return None;
        }
        let Lookahead::Available(chunk) = std::mem::replace(&mut *spare, Lookahead::InFlight)
        else {
            unreachable!()
        };
        self.needs_lookahead.store(true, Ordering::Release);
        Some(chunk)
    }
    pub(super) fn return_lookahead(&self, mut chunk: Box<Chunk>) -> (Option<Box<Chunk>>, bool) {
        let mut spare = self.lookahead.lock();
        if matches!(*spare, Lookahead::Closed)
            || (!chunk.lookahead && matches!(*spare, Lookahead::Available(_)))
        {
            return (Some(chunk), false);
        }
        chunk.len = 0;
        let old = std::mem::replace(&mut *spare, Lookahead::Available(chunk));
        self.needs_lookahead.store(false, Ordering::Release);
        (
            match old {
                Lookahead::Available(old) => Some(old),
                _ => None,
            },
            true,
        )
    }
    fn close_lookahead(&self) {
        *self.lookahead.lock() = Lookahead::Closed;
        self.needs_lookahead.store(false, Ordering::Release);
    }
}

pub(in crate::control) struct Download<'a> {
    writer: RemoteWriteHalf<'a>,
    chunk: Option<Box<Chunk>>,
}

impl<'a> RemoteWriteHalf<'a> {
    pub(in crate::control) fn funded_download(self, credit: MemoryReservation) -> Download<'a> {
        assert_eq!(credit.bytes(), LOOKAHEAD_MEMORY);
        let spare = Chunk::funded(SMALL_CHUNK, credit, true);
        let prev = std::mem::replace(
            &mut *self.wire.lookahead.lock(),
            Lookahead::Available(spare),
        );
        assert!(matches!(prev, Lookahead::Closed));
        Download {
            writer: self,
            chunk: None,
        }
    }
    fn poll_read_from<R: AsyncRead + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        rd: &mut R,
        current: &mut Option<Box<Chunk>>,
    ) -> Poll<io::Result<usize>> {
        let wire = self.wire;
        wire.writer.register(cx.waker());
        if current.is_none() {
            let room = wire.tx.has_room();
            *current = if room {
                wire.pool.allocate(self.tx.bulk)
            } else {
                None
            };
            if current.is_none() {
                *current = wire.take_lookahead();
            }
            if current.is_none() {
                if room && !wire.tx_budget.swap(true, Ordering::AcqRel) {
                    wire.owner.wake_by_ref();
                }
                return Poll::Pending;
            }
        }
        let chunk = current.as_mut().expect("exclusive download buffer");
        debug_assert_eq!(chunk.len, 0);
        let mut dst = ReadBuf::new(&mut chunk.bytes);
        match Pin::new(rd).poll_read(cx, &mut dst) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                chunk.len = dst.filled().len();
                Poll::Ready(Ok(chunk.len))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }
}
impl DownloadSink for Download<'_> {
    fn writer(&mut self) -> &mut (impl AsyncWrite + Send + Unpin) {
        &mut self.writer
    }
    fn poll_read_from<R: AsyncRead + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        rd: &mut R,
    ) -> Poll<io::Result<usize>> {
        let r = self.writer.poll_read_from(cx, rd, &mut self.chunk);
        if matches!(&r, Poll::Ready(Ok(0) | Err(_))) {
            self.chunk.take();
            self.writer.wire.close_lookahead();
        }
        r
    }
    fn poll_publish(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let wire = self.writer.wire;
        wire.writer.register(cx.waker());
        if let Some(&e) = wire.tx_error.get() {
            return Poll::Ready(Err(stream_error(e)));
        }
        if wire.shutdown.load(Ordering::Acquire) {
            return Poll::Ready(Err(stream_error(StreamError::Closed)));
        }
        if !wire.tx.has_room() {
            wire.backpressure.fetch_add(1, Ordering::Relaxed);
            return Poll::Pending;
        }
        let chunk = self.chunk.take().expect("nonempty download read");
        let n = chunk.len;
        debug_assert_ne!(n, 0);
        if self.writer.tx.publish(&wire.tx, chunk) {
            wire.owner.wake_by_ref();
        }
        Poll::Ready(Ok(n))
    }
}
impl Drop for Download<'_> {
    fn drop(&mut self) {
        self.writer.wire.close_lookahead();
    }
}
