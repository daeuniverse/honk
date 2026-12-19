//! Both directions belong to one task. Keep cursors across polls, never a split
//! handle, frame loan or borrow of either stream.
use super::*;
use honk_outbound::proxy::{BufferedDuplex, anytls::AnyTlsStream};
use std::future::poll_fn;
use tokio::io::ReadBuf;

#[derive(Default)]
enum Phase {
    #[default]
    Start,
    Copy,
    Flush,
    Shutdown,
    Done,
}

pub(super) struct Way<'a> {
    phase: Phase,
    progress: &'a CopyProgress,
    observed: RelayIo<()>,
    written: u64,
    seen: u64,
    eof: &'a Eof<'a>,
    park: Option<&'a Park<'a>>,
}

type Step = Poll<Result<usize, RelayError>>;

impl<'a> Way<'a> {
    fn new(
        progress: &'a CopyProgress,
        eof: &'a Eof<'a>,
        upload: bool,
        park: Option<&'a Park<'a>>,
    ) -> Self {
        Self {
            phase: Phase::Start,
            progress,
            observed: RelayIo::direction((), eof.live, upload),
            written: 0,
            seen: 0,
            eof,
            park,
        }
    }

    fn offer(&mut self, n: usize) {
        // A pending/short writer may be shown this prefix again.
        let end = self.written + n as u64;
        if end > self.seen {
            let delta = end - self.seen;
            self.seen = end;
            self.progress.read.store(end, Ordering::Relaxed);
            self.observed.read_bytes(delta);
        }
    }

    fn downlink<T, W: AsyncWrite + Unpin + ?Sized>(
        &self,
        cx: &mut Context<'_>,
        wr: &mut W,
        read: Poll<io::Result<T>>,
    ) -> Poll<Result<T, RelayError>> {
        match read {
            Poll::Ready(result) => Poll::Ready(result.map_err(|e| RelayError::new(e, false))),
            Poll::Pending => {
                ready!(self.pending_read(cx, wr))?;
                Poll::Pending
            }
        }
    }

    fn pending_read<W: AsyncWrite + Unpin + ?Sized>(
        &self,
        cx: &mut Context<'_>,
        wr: &mut W,
    ) -> Poll<Result<(), RelayError>> {
        let upload = self.observed.upload;
        let flushed = Pin::new(wr).poll_flush(cx);
        if let Some(park) = self.park {
            park.set_waiting(upload, matches!(flushed, Poll::Ready(Ok(()))));
        }
        flushed.map_err(|e| RelayError::new(e, !upload))
    }

    fn poll<W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        wr: &mut W,
        mut step: impl FnMut(&mut Self, &mut Context<'_>, &mut W) -> Step,
    ) -> Poll<Result<(), RelayError>> {
        let upload = self.observed.upload;
        let write_err = |e| RelayError::new(e, !upload);
        loop {
            match self.phase {
                Phase::Start => {
                    ready!(Pin::new(&mut *wr).poll_flush(cx)).map_err(write_err)?;
                    self.phase = Phase::Copy;
                }
                Phase::Copy => {
                    let budget = ready!(tokio::task::coop::poll_proceed(cx));
                    let n = ready!(step(self, cx, wr))?;
                    if self.park.is_some_and(Park::taken) {
                        return Poll::Ready(Ok(()));
                    }
                    if n == 0 {
                        self.eof.record(upload);
                        self.phase = Phase::Flush;
                    } else {
                        budget.made_progress();
                        self.written += n as u64;
                        self.observed.transferred(n);
                        self.progress.written.store(self.written, Ordering::Relaxed);
                    }
                }
                Phase::Flush => {
                    ready!(Pin::new(&mut *wr).poll_flush(cx)).map_err(write_err)?;
                    self.phase = Phase::Shutdown;
                }
                Phase::Shutdown => {
                    ready!(Pin::new(&mut *wr).poll_shutdown(cx)).map_err(write_err)?;
                    self.phase = Phase::Done;
                }
                Phase::Done => return Poll::Ready(Ok(())),
            }
        }
    }

    fn write<W: AsyncWrite + Unpin + ?Sized>(
        &self,
        cx: &mut Context<'_>,
        wr: &mut W,
        data: &[u8],
    ) -> Step {
        let error = |e| RelayError::new(e, !self.observed.upload);
        let n = ready!(Pin::new(wr).poll_write(cx, data)).map_err(error)?;
        if n == 0 {
            return Poll::Ready(Err(error(io::ErrorKind::WriteZero.into())));
        }
        Poll::Ready(Ok(n))
    }
}

#[derive(Default)]
struct Buffer {
    bytes: Box<[u8]>,
    start: usize,
    end: usize,
    idle: Option<IdleShrink>,
}

impl Buffer {
    fn resize(&mut self, size: usize, _upload: bool) {
        self.bytes = vec![0; size].into_boxed_slice();
        #[cfg(test)]
        if !_upload {
            DOWNLINK_COPY_ALLOCS.update(|n| n + 1);
        }
    }

    fn fill<R: AsyncRead + Unpin + ?Sized, W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        way: &mut Way<'_>,
        cx: &mut Context<'_>,
        rd: &mut R,
        wr: &mut W,
    ) -> Poll<Result<(), RelayError>> {
        if self.start != self.end {
            return Poll::Ready(Ok(()));
        }
        let upload = way.observed.upload;
        // A suspended read may still owe a flush; it isn't a fresh park boundary.
        if (self.end != 0 || self.bytes.is_empty()) && way.park.is_some_and(|p| p.take(upload)) {
            return Poll::Ready(Ok(()));
        }
        if self.bytes.is_empty() {
            self.resize(RELAY_BUF_MIN, upload);
        } else if self.end == self.bytes.len() && self.end < RELAY_BUF_SIZE {
            self.resize(RELAY_BUF_SIZE, upload);
        }
        self.start = 0;
        self.end = 0;
        let mut buf = ReadBuf::new(&mut self.bytes);
        match Pin::new(rd).poll_read(cx, &mut buf) {
            Poll::Pending => {
                ready!(way.pending_read(cx, wr))?;
                poll_idle_shrink(&mut self.idle, &mut self.bytes, way.written, cx);
                Poll::Pending
            }
            Poll::Ready(r) => {
                if let Some(park) = way.park {
                    park.set_waiting(upload, false);
                }
                r.map_err(|e| RelayError::new(e, upload))?;
                self.end = buf.filled().len();
                way.offer(self.end);
                if self.end == 0 {
                    self.bytes = Box::default();
                    self.idle = None;
                }
                Poll::Ready(Ok(()))
            }
        }
    }

    fn copy<R: AsyncRead + Unpin + ?Sized, W: AsyncWrite + Unpin + ?Sized>(
        &mut self,
        way: &mut Way<'_>,
        cx: &mut Context<'_>,
        rd: &mut R,
        wr: &mut W,
    ) -> Step {
        ready!(self.fill(way, cx, rd, wr))?;
        if self.start == self.end {
            return Poll::Ready(Ok(0));
        }
        let n = ready!(way.write(cx, wr, &self.bytes[self.start..self.end]))?;
        self.start += n;
        Poll::Ready(Ok(n))
    }
}

// The packet relay already owns COPY_BUFFER_MEMORY. At most one 64 KiB
// plaintext flight plus its small-buffer replacement and cursor metadata.
#[cfg(target_os = "linux")]
pub(super) struct TlsBatch {
    slots: Vec<(Box<[u8]>, usize)>,
    limit: usize,
    head: usize,
    start: usize,
    count: usize,
    chunk: usize,
    next: usize,
    terminal: Option<io::Result<()>>,
    idle: Option<IdleShrink>,
}

#[cfg(target_os = "linux")]
impl TlsBatch {
    pub(super) fn new(chunk: usize) -> Self {
        let capacity = ((RELAY_BUF_SIZE + 1) / chunk).max(1);
        debug_assert!(
            capacity * (chunk + size_of::<(Box<[u8]>, usize)>())
                + RELAY_BUF_SIZE
                + RELAY_BUF_MIN
                + 2 * size_of::<tokio::time::Sleep>()
                <= COPY_BUFFER_MEMORY
        );
        Self {
            slots: Vec::with_capacity(capacity),
            limit: capacity,
            head: 0,
            start: 0,
            count: 0,
            chunk,
            next: chunk,
            terminal: None,
            idle: None,
        }
    }

    fn finish(&mut self, result: io::Result<()>) -> Step {
        self.slots.clear();
        self.idle = None;
        Poll::Ready(result.map(|()| 0).map_err(|e| RelayError::new(e, false)))
    }

    pub(super) fn exchange<R: AsyncRead + Unpin + ?Sized>(
        &mut self,
        way: &mut Way<'_>,
        cx: &mut Context<'_>,
        rd: &mut R,
        wr: &mut crate::control::netstack::FlowIo,
    ) -> Step {
        if self.head == self.count {
            if let Some(result) = self.terminal.take() {
                return self.finish(result);
            }
            self.head = 0;
            self.count = 0;
            let mut total = 0;
            let mut room = self.next;
            while self.count < self.limit {
                if self.slots.len() == self.count {
                    self.slots.push((vec![0; self.chunk].into_boxed_slice(), 0));
                    #[cfg(test)]
                    if self.count == 0 {
                        DOWNLINK_COPY_ALLOCS.update(|n| n + 1);
                    }
                }
                let (data, n) = &mut self.slots[self.count];
                let cap = room.min(data.len());
                let mut dst = ReadBuf::new(&mut data[..cap]);
                match Pin::new(&mut *rd).poll_read(cx, &mut dst) {
                    Poll::Pending if total == 0 => {
                        ready!(way.pending_read(cx, wr))?;
                        if (self.slots.len() > 1 || self.slots[0].0.len() > RELAY_BUF_MIN)
                            && idle_elapsed(&mut self.idle, way.written, cx)
                        {
                            self.slots.truncate(1);
                            if self.chunk > RELAY_BUF_MIN {
                                self.slots[0].0 = vec![0; RELAY_BUF_MIN].into_boxed_slice();
                            }
                        }
                        return Poll::Pending;
                    }
                    Poll::Pending => break,
                    Poll::Ready(Ok(())) if !dst.filled().is_empty() => {
                        *n = dst.filled().len();
                        total += *n;
                        self.count += 1;
                        // BatchRead already drains to Pending. Don't probe a short tail.
                        if *n < cap || data.len() < self.chunk {
                            break;
                        }
                        room = self.chunk;
                    }
                    Poll::Ready(result) => {
                        if total == 0 {
                            return self.finish(result);
                        }
                        self.terminal = Some(result);
                        break;
                    }
                }
            }
            way.offer(total);
        }
        let chunks = chunk_views(&mut self.slots[self.head..self.count], self.start);
        let (written, next) =
            ready!(wr.poll_write_chunks(cx, chunks)).map_err(|e| RelayError::new(e, true))?;
        self.next = next;
        let mut left = written;
        while left != 0 {
            let len = self.slots[self.head].1;
            let n = left.min(len - self.start);
            self.start += n;
            left -= n;
            if self.start == len {
                if len < self.chunk && len == self.slots[self.head].0.len() {
                    self.slots[self.head].0 = vec![0; self.chunk].into_boxed_slice();
                }
                self.start = 0;
                self.head += 1;
            }
        }
        Poll::Ready(Ok(written))
    }
}

pub(super) fn buffered<R: BufferedDuplex + ?Sized, W: AsyncWrite + Unpin>(
    way: &mut Way<'_>,
    cx: &mut Context<'_>,
    rd: &mut R,
    wr: &mut W,
) -> Step {
    let read = Pin::new(&mut *rd).poll_fill_buf(cx);
    let buf = ready!(way.downlink(cx, wr, read))?;
    if buf.is_empty() {
        return Poll::Ready(Ok(0));
    }
    way.offer(buf.len());
    let n = ready!(way.write(cx, wr, buf))?;
    Pin::new(rd).consume(n);
    Poll::Ready(Ok(n))
}

pub(super) fn anytls<W: AsyncWrite + Unpin>(
    way: &mut Way<'_>,
    cx: &mut Context<'_>,
    rd: &mut AnyTlsStream,
    wr: &mut W,
) -> Step {
    let read = rd.poll_frame(cx);
    let Some(frame) = ready!(way.downlink(cx, wr, read))? else {
        return Poll::Ready(Ok(0));
    };
    way.offer(frame.bytes().len());
    let n = ready!(way.write(cx, wr, frame.bytes()))?;
    frame.consume(n);
    Poll::Ready(Ok(n))
}

#[cfg(target_os = "linux")]
pub(super) fn anytls_tun(
    way: &mut Way<'_>,
    cx: &mut Context<'_>,
    rd: &mut AnyTlsStream,
    wr: &mut crate::control::netstack::FlowIo,
    chunk: usize,
) -> Step {
    let read = rd.poll_frame_batch(cx, RELAY_BUF_SIZE + 1);
    let Some(mut frame) = ready!(way.downlink(cx, wr, read))? else {
        return Poll::Ready(Ok(0));
    };
    way.offer(frame.batch_len());
    let (n, _) = ready!(wr.poll_write_chunks(cx, frame.write_batch(chunk)))
        .map_err(|e| RelayError::new(e, true))?;
    frame.consume(n);
    Poll::Ready(Ok(n))
}

#[cfg(target_os = "linux")]
fn chunk_views(
    slots: &mut [(Box<[u8]>, usize)],
    start: usize,
) -> impl Iterator<Item = honk_netstack::TcpChunk<'_>> {
    slots.iter_mut().enumerate().map(move |(i, (data, len))| {
        if i == 0 && start != 0 {
            honk_netstack::TcpChunk::Borrowed(&data[start..*len])
        } else {
            honk_netstack::TcpChunk::Exchange(data, *len)
        }
    })
}

pub(super) async fn duplex<C, P>(
    client: &mut C,
    proxy: &mut P,
    park: Option<&Park<'_>>,
    live: Option<&RelayProgress>,
    mut download: impl FnMut(&mut Way<'_>, &mut Context<'_>, &mut P, &mut C) -> Step,
) -> Result<(u64, u64), RelayError>
where
    C: AsyncRead + AsyncWrite + Unpin,
    P: AsyncWrite + Unpin + ?Sized,
{
    let (up, down) = (CopyProgress::default(), CopyProgress::default());
    let eof = Eof {
        live,
        ..Default::default()
    };
    let mut upload = Buffer::default();
    let mut u = Way::new(&up, &eof, true, park);
    let mut d = Way::new(&down, &eof, false, park);
    let mut first = false;
    let both = poll_fn(|cx| {
        first = !first;
        let mut complete = true;
        for up in [first, !first] {
            let result = if up {
                u.poll(cx, proxy, |way, cx, wr| upload.copy(way, cx, client, wr))
            } else {
                d.poll(cx, client, |way, cx, wr| download(way, cx, proxy, wr))
            };
            match result {
                Poll::Ready(r) => r?,
                Poll::Pending => complete = false,
            }
            if park.is_some_and(Park::taken) {
                return Poll::Ready(Ok(()));
            }
        }
        if complete {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    });
    monitor(both, &up, &down, &eof, || 0)
        .await
        .map(|(bytes, _)| bytes)
}

pub(super) async fn copy_phase<
    C: AsyncRead + AsyncWrite + Unpin,
    P: AsyncRead + AsyncWrite + Unpin,
>(
    client: &mut C,
    proxy: &mut P,
    park: Option<&Park<'_>>,
    live: Option<&RelayProgress>,
) -> Result<(u64, u64), RelayError> {
    let mut buf = Buffer::default();
    duplex(client, proxy, park, live, |way, cx, rd, wr| {
        buf.copy(way, cx, rd, wr)
    })
    .await
}

#[cfg(test)]
pub(super) async fn copy_way<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    rd: &mut R,
    wr: &mut W,
    progress: &CopyProgress,
    eof: &Eof<'_>,
    upload: bool,
    park: Option<&Park<'_>>,
) -> Result<(), RelayError> {
    let mut buf = Buffer::default();
    let mut way = Way::new(progress, eof, upload, park);
    poll_fn(|cx| way.poll(cx, wr, |way, cx, wr| buf.copy(way, cx, rd, wr))).await
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::control::netstack::{
        PacketScope,
        tests::{TX_BATCHES, config, handshake, limits},
    };

    #[tokio::test(start_paused = true)]
    async fn tls_exchanges_ready_records_before_parking_or_reporting_failure() {
        for (records, error) in [(2, false), (2, true), (4, false)] {
            let mut cfg = config();
            if records == 4 {
                cfg.tcp_chunk = Some(16384);
                cfg.tcp_snd_buf_max = 65536;
            }
            let now = std::time::Instant::now();
            let budget = honk_netstack::MemoryBudget::new(32 << 20);
            let (scope, owner) = PacketScope::new(cfg, budget.clone(), limits(), now).unwrap();
            let (mut flow, _) = handshake(&scope, now, "10.0.0.2:40000".parse().unwrap(), 100);
            let mut batch = TlsBatch::new(flow.tx_chunk_size().unwrap());
            let progress = CopyProgress::default();
            let eof = Eof::default();
            let mut way = Way::new(&progress, &eof, false, None);
            let mut cx = Context::from_waker(std::task::Waker::noop());
            let mut rd = ReadyRecords {
                left: records,
                error,
                ptrs: Vec::new(),
            };
            let bytes = if records == 4 { 65536 } else { 8192 };
            TX_BATCHES.set(0);
            let result = batch.exchange(&mut way, &mut cx, &mut rd, &mut flow);
            assert!(
                matches!(result, Poll::Ready(Ok(n)) if n == bytes),
                "{result:?}"
            );
            assert_eq!(progress.snapshot().0, bytes as u64);
            assert_eq!(TX_BATCHES.get(), 1);
            assert_eq!(rd.ptrs.len(), records);
            for (i, ptr) in rd.ptrs.iter().enumerate() {
                assert_ne!(batch.slots[i].0.as_ptr(), *ptr, "chunk transfer copied");
            }
            let result = batch.exchange(&mut way, &mut cx, &mut rd, &mut flow);
            if error {
                assert!(
                    matches!(result, Poll::Ready(Err(e)) if e.error.kind() == io::ErrorKind::ConnectionReset)
                );
            } else {
                assert!(result.is_pending());
                tokio::time::advance(RELAY_BUF_IDLE_SHRINK + std::time::Duration::from_millis(1))
                    .await;
                for _ in 0..2 {
                    assert!(
                        batch
                            .exchange(&mut way, &mut cx, &mut rd, &mut flow)
                            .is_pending()
                    );
                    assert_eq!(batch.slots.len(), 1);
                    assert!(batch.slots[0].0.len() <= RELAY_BUF_MIN);
                    if records == 2 {
                        assert!(batch.slots.len() * batch.chunk <= RELAY_BUF_MIN);
                    }
                }
            }
            assert_eq!(TX_BATCHES.get(), 1);
            scope.shutdown(true);
            drop((flow, scope, owner));
            assert_eq!(budget.used(), 0);
        }
    }

    struct ReadyRecords {
        left: usize,
        error: bool,
        ptrs: Vec<*const u8>,
    }
    impl AsyncRead for ReadyRecords {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.left == 0 {
                return if self.error {
                    Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
                } else {
                    Poll::Pending
                };
            }
            self.left -= 1;
            let dst = buf.initialize_unfilled();
            self.ptrs.push(dst.as_ptr());
            dst.fill(self.left as u8);
            buf.advance(buf.remaining());
            Poll::Ready(Ok(()))
        }
    }
}
