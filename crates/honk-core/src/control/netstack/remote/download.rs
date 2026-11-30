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
            self.wait_lookahead.swap(false, Ordering::AcqRel),
        )
    }
    fn close_lookahead(&self) {
        *self.lookahead.lock() = Lookahead::Closed;
        self.needs_lookahead.store(false, Ordering::Release);
    }

    fn publish_room(&self, limit: usize) -> io::Result<bool> {
        if let Some(&e) = self.tx_error.get() {
            return Err(stream_error(e));
        }
        if self.shutdown.load(Ordering::Acquire) {
            return Err(stream_error(StreamError::Closed));
        }
        Ok(self.tx.has_room_under(limit))
    }
}

const PROBE_ROUNDS: u8 = 3;

#[derive(Clone, Copy)]
enum DownloadTier {
    Small,
    Bulk { full: u8, probes_left: u8 },
    ProbeLarge { attempts_left: u8, probes_left: u8 },
    BulkCapped,
    Large,
}

impl DownloadTier {
    const FIRST_BULK: Self = Self::Bulk {
        full: 0,
        probes_left: PROBE_ROUNDS,
    };

    fn ring_limit(self) -> usize {
        match self {
            Self::ProbeLarge { .. } | Self::Large => LARGE_SLOTS,
            _ => SLOTS,
        }
    }

    fn allocate(self, pool: &RemoteChunkPool) -> Option<Box<Chunk>> {
        match self {
            Self::Small => pool.allocate(false),
            Self::ProbeLarge { .. } | Self::Large => pool.allocate_large(),
            _ => pool.allocate(true),
        }
    }

    fn after_read(self, size: usize, len: usize) -> Self {
        match self {
            Self::Small if len >= SMALL_CHUNK => Self::FIRST_BULK,
            Self::Bulk { full, probes_left } if size == BULK_CHUNK && len >= BULK_CHUNK => {
                // Short records and borrowed lookahead say nothing about steady-state capacity.
                let threshold = match PROBE_ROUNDS - probes_left {
                    0 => 4,
                    1 => 32,
                    _ => 128,
                };
                let full = full + 1;
                if full == threshold {
                    Self::ProbeLarge {
                        attempts_left: 2,
                        probes_left: probes_left - 1,
                    }
                } else {
                    Self::Bulk { full, probes_left }
                }
            }
            Self::ProbeLarge {
                attempts_left,
                probes_left,
            } if size == LARGE_CHUNK => {
                if len > BULK_CHUNK {
                    Self::Large
                } else if attempts_left > 1 {
                    Self::ProbeLarge {
                        attempts_left: attempts_left - 1,
                        probes_left,
                    }
                } else if probes_left > 0 {
                    Self::Bulk {
                        full: 0,
                        probes_left,
                    }
                } else {
                    Self::BulkCapped
                }
            }
            _ => self,
        }
    }
}

pub(in crate::control) struct Download<'a> {
    writer: RemoteWriteHalf<'a>,
    chunk: Option<Box<Chunk>>,
    tier: DownloadTier,
    waiting: bool,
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
            tier: if self.tx.bulk {
                DownloadTier::FIRST_BULK
            } else {
                DownloadTier::Small
            },
            waiting: false,
            writer: self,
            chunk: None,
        }
    }
}

impl Download<'_> {
    fn read_chunk(&mut self, cx: &Context<'_>) -> Option<Box<Chunk>> {
        let wire = self.writer.wire;
        let limit = self.tier.ring_limit();
        let room = wire.tx.has_room_under(limit);
        let mut chunk = room
            .then(|| self.tier.allocate(&wire.pool))
            .flatten()
            .or_else(|| wire.take_lookahead());
        if chunk.is_none() {
            wire.writer.register(cx.waker());
            self.waiting = true;
            wire.wait_lookahead.store(true, Ordering::Release);
            if room && !wire.tx_budget.swap(true, Ordering::AcqRel) {
                wire.owner.wake_by_ref();
            }
            fence(Ordering::SeqCst);
            chunk = wire.take_lookahead().or_else(|| {
                wire.tx
                    .has_room_under(limit)
                    .then(|| self.tier.allocate(&wire.pool))
                    .flatten()
            });
        }
        if self.waiting && chunk.is_some() {
            self.waiting = false;
            wire.wait_lookahead.store(false, Ordering::Relaxed);
            wire.tx_budget.store(false, Ordering::Release);
        }
        chunk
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
        if self.chunk.is_none() {
            self.chunk = self.read_chunk(cx);
        }
        let Some(chunk) = &mut self.chunk else {
            return Poll::Pending;
        };
        debug_assert_eq!(chunk.len, 0);
        let size = chunk.target();
        let offered = match self.tier {
            DownloadTier::Small => size.min(SMALL_CHUNK),
            DownloadTier::Bulk { .. } | DownloadTier::BulkCapped => size.min(BULK_CHUNK),
            _ => size,
        };
        let mut dst = ReadBuf::new(&mut chunk.bytes[..offered]);
        let result = std::task::ready!(Pin::new(rd).poll_read(cx, &mut dst));
        let n = dst.filled().len();
        if result.is_ok() && n != 0 {
            chunk.len = n;
            self.tier = self.tier.after_read(offered, n);
        } else {
            self.chunk.take();
            self.writer.wire.close_lookahead();
        }
        Poll::Ready(result.map(|()| n))
    }
    fn poll_publish(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let wire = self.writer.wire;
        let limit = self.tier.ring_limit();
        if !wire.publish_room(limit)? {
            wire.writer.register(cx.waker());
            if !wire.publish_room(limit)? {
                wire.backpressure.fetch_add(1, Ordering::Relaxed);
                return Poll::Pending;
            }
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
        if self.waiting {
            self.writer
                .wire
                .wait_lookahead
                .store(false, Ordering::Relaxed);
            self.writer.wire.tx_budget.store(false, Ordering::Release);
        }
        self.writer.wire.close_lookahead();
    }
}
