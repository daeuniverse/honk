use super::RecordReads;
use super::bridge::{IoPoll, bare_transient, poll_io};
use std::io::{self, Read};
use std::net::TcpStream;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream as Tcp;

const RECORD: usize = 18 * 1024 + 5;
const BULK: usize = 64 * 1024;

thread_local! {
    static READ_SPARE: std::cell::RefCell<Vec<Box<[u8]>>> = const {std::cell::RefCell::new(Vec::new())};
}

type Restore<S> = Box<dyn FnOnce(Tcp) -> S + Send + Sync>;
impl<S> std::fmt::Debug for RecordReader<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordReader").finish_non_exhaustive()
    }
}

/// Below BoringSSL, grow only after consecutive saturated carrier reads.
pub struct RecordReader<S> {
    // Only handoff moves the carrier; read offsets and the flight receipt stay put.
    pub(super) inner: Option<S>,
    pub(super) sync: Option<(TcpStream, Restore<S>)>,
    buf: Box<[u8]>,
    pos: usize,
    end: usize,
    full: u8,
    flight: Flight,
    #[cfg(test)]
    pub(super) test_flight_limit: Option<usize>,
}

impl<S> RecordReader<S> {
    pub(super) fn new(inner: S, reads: RecordReads) -> Self {
        let size = match reads {
            RecordReads::Exact => 1,
            RecordReads::Buffered => RECORD,
        };
        Self {
            inner: Some(inner),
            sync: None,
            buf: vec![0; size].into_boxed_slice(),
            pos: 0,
            end: 0,
            full: 0,
            flight: Flight::default(),
            #[cfg(test)]
            test_flight_limit: None,
        }
    }

    #[cfg(test)]
    pub(super) fn flight_capacity(&self) -> usize {
        self.flight.bytes.capacity()
    }

    fn park_bulk(&mut self) {
        debug_assert!(self.buffer().is_empty() && self.buf.len() == BULK);
        self.pos = 0;
        self.end = 0;
        self.full = 2;
        let buf = std::mem::take(&mut self.buf);
        READ_SPARE.with_borrow_mut(|pool| {
            if pool.len() < 4 {
                pool.push(buf);
            }
        });
    }

    pub fn get_ref(&self) -> &S {
        self.inner.as_ref().expect("not async")
    }
    pub fn get_mut(&mut self) -> &mut S {
        self.inner.as_mut().expect("not async")
    }
    pub(crate) fn has_flight(&self) -> bool {
        let f = &self.flight;
        !f.bytes.is_empty() || f.retry.is_some() || f.completion.is_some()
    }
    #[cfg(feature = "rprx")]
    pub(crate) fn exact(&self) -> bool {
        self.buf.len() == 1
    }
    pub(super) fn buffered_bytes(&self) -> usize {
        self.buf.len() + self.flight.bytes.capacity()
    }
    pub(crate) fn sync_bytes(&self) -> usize {
        (if self.buf.is_empty() {
            RECORD
        } else {
            self.buf.len()
        }) + self.flight.bytes.capacity()
    }
    pub(super) fn unpark(&mut self) {
        let size = match &self.sync {
            Some(_) if self.buf.is_empty() => {
                self.buf = vec![0; RECORD].into_boxed_slice();
                self.full = 0;
                return;
            }
            None if self.full == 2 => BULK,
            _ => return,
        };
        self.buf = READ_SPARE
            .with_borrow_mut(Vec::pop)
            .unwrap_or_else(|| vec![0; size].into_boxed_slice());
        self.full = 0;
    }
    pub(crate) fn sync_read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        let tcp = &mut self.sync.as_mut().unwrap().0;
        if self.pos == self.end {
            if dst.len() >= self.buf.len() {
                return tcp.read(dst);
            }
            self.end = tcp.read(&mut self.buf)?;
            self.pos = 0;
            self.full = 0;
        }
        let n = self.buffer().read(dst)?;
        self.pos += n;
        Ok(n)
    }
    pub fn buffer(&self) -> &[u8] {
        &self.buf[self.pos..self.end]
    }
}

impl<S: AsyncRead + Unpin> AsyncBufRead for RecordReader<S> {
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        let this = self.get_mut();
        if this.pos == this.end {
            this.unpark();
            let mut buf = ReadBuf::new(&mut this.buf);
            match Pin::new(this.inner.as_mut().unwrap()).poll_read(cx, &mut buf) {
                Poll::Pending if buf.capacity() == BULK => {
                    this.park_bulk();
                    return Poll::Pending;
                }
                poll => ready!(poll)?,
            }
            this.end = buf.filled().len();
            this.pos = 0;
            if this.buf.len() == RECORD {
                this.full = if this.end == RECORD { this.full + 1 } else { 0 };
            }
        }
        Poll::Ready(Ok(this.buffer()))
    }

    fn consume(mut self: Pin<&mut Self>, amt: usize) {
        self.pos += amt.min(self.end - self.pos);
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for RecordReader<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> IoPoll<()> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // Vision always bypasses the buffer for a nonempty read.
        if !self.buf.is_empty() && self.buffer().is_empty() && out.remaining() >= self.buf.len() {
            let poll = Pin::new(self.inner.as_mut().unwrap()).poll_read(cx, out);
            if poll.is_pending() && self.buf.len() == BULK {
                self.park_bulk();
            }
            return poll;
        }
        let data = ready!(self.as_mut().poll_fill_buf(cx))?;
        let n = out.remaining().min(data.len());
        out.put_slice(&data[..n]);
        self.consume(n);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RecordReader<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> IoPoll<usize> {
        let this = self.get_mut();
        let tcp = this.inner.as_mut().unwrap();
        let f = &mut this.flight;
        let limit = MAX_FLIGHT;
        #[cfg(test)]
        let limit = this.test_flight_limit.unwrap_or(limit);
        // Force two BIO callbacks in the final SSL_write without changing
        // the ciphertext: BoringSSL retries the rest of this short write.
        #[cfg(test)]
        let buf =
            if this.test_flight_limit.is_some() && f.last && !f.armed && tcp.is_write_vectored() {
                &buf[..buf.len().min(1)]
            } else {
                buf
            };
        if f.collecting && f.bytes.len() + buf.len() <= limit {
            // Borrow the last record while the BIO still owns it. A short
            // write transfers the remainder into the same owned flight.
            if f.last && !f.armed && !f.bytes.is_empty() && tcp.is_write_vectored() {
                let slices = [io::IoSlice::new(&f.bytes[f.sent..]), io::IoSlice::new(buf)];
                match Pin::new(tcp).poll_write_vectored(cx, &slices) {
                    Poll::Ready(Ok(0)) => {
                        f.clear_bytes();
                        return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                    }
                    Poll::Ready(Ok(n)) => {
                        f.sent += n;
                        if f.sent >= f.bytes.len() {
                            let consumed = f.sent - f.bytes.len();
                            f.clear_bytes();
                            f.bytes.extend_from_slice(&buf[consumed..]);
                            return Poll::Ready(Ok(buf.len()));
                        }
                    }
                    // Neither error armed a waiter. Drain both slices as one owned write.
                    Poll::Ready(Err(e)) if bare_transient(&e) => {}
                    Poll::Ready(Err(e)) => {
                        f.clear_bytes();
                        return Poll::Ready(Err(e));
                    }
                    Poll::Pending => f.armed = true,
                }
            }
            f.bytes.extend_from_slice(buf);
            return Poll::Ready(Ok(buf.len()));
        }
        ready!(this.drain(cx))?;
        poll_io(cx, |cx| Pin::new(this.get_mut()).poll_write(cx, buf))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> IoPoll<()> {
        ready!(self.finish_flight(cx))?;
        Pin::new(self.inner.as_mut().unwrap()).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> IoPoll<()> {
        ready!(self.finish_flight(cx))?;
        Pin::new(self.inner.as_mut().unwrap()).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> IoPoll<usize> {
        ready!(self.drain(cx))?;
        Pin::new(self.inner.as_mut().unwrap()).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.get_ref().is_write_vectored()
    }
}

// Only a relay poll owns a flight. Handshakes, reads (including alerts),
// ordinary TlsStream users and Vision never enable collection.
const PLAIN: usize = 16 << 10;
const MAX_FLIGHT: usize = 4 * RECORD;
thread_local! {
    static SPARE: std::cell::Cell<Vec<u8>> = const { std::cell::Cell::new(Vec::new()) };
}

#[derive(Default, Debug)]
struct Flight {
    bytes: Vec<u8>,
    sent: usize,
    collecting: bool,
    last: bool,
    armed: bool,
    retry: Option<std::ops::Range<usize>>,
    completion: Option<io::Result<usize>>,
    failed: bool,
}

impl Flight {
    fn clear_bytes(&mut self) {
        self.bytes.clear();
        self.sent = 0;
    }

    // An explicit flush or shutdown after an abandoned write consumes its receipt.
    fn finish(&mut self) -> io::Result<()> {
        if !self.collecting
            && let Some(result) = self.completion.take()
        {
            self.failed = result.is_err();
            result?;
        }
        Ok(())
    }
}

impl<S: AsyncWrite + Unpin> RecordReader<S> {
    pub(super) fn finish_flight(&mut self, cx: &mut Context<'_>) -> IoPoll<()> {
        ready!(self.drain(cx))?;
        Poll::Ready(self.flight.finish())
    }

    fn drain(&mut self, cx: &mut Context<'_>) -> IoPoll<()> {
        let f = &mut self.flight;
        // Repolling the carrier supersedes a previous vectored registration.
        f.armed = false;
        if f.failed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        while f.sent < f.bytes.len() {
            let suffix = &f.bytes[f.sent..];
            let io = self.inner.as_mut().unwrap();
            match ready!(poll_io(cx, |cx| Pin::new(&mut *io).poll_write(cx, suffix))) {
                Ok(n) if n > 0 => f.sent += n,
                result => {
                    f.failed = true;
                    return Poll::Ready(Err(result
                        .err()
                        .unwrap_or_else(|| io::ErrorKind::WriteZero.into())));
                }
            }
        }
        if f.bytes.capacity() != 0 {
            f.clear_bytes();
            SPARE.set(std::mem::take(&mut f.bytes));
        }
        Poll::Ready(Ok(()))
    }
}

// The connector enables partial SSL writes. Advance by SSL's actual return
// value, not by counting BIO callbacks (KeyUpdate may add another record).
// On backpressure retry only the ciphertext suffix, never the encryption.
pub(super) fn relay_write<S: AsyncRead + AsyncWrite + Unpin>(
    tls: &mut super::TlsStream<S>,
    cx: &mut Context<'_>,
    src: &[u8],
) -> IoPoll<usize> {
    let pending = tls.pending_write.is_some();
    let io = tls.get_mut();
    // WANT_WRITE requires the same slice before acknowledging any prefix.
    if let Some(range) = &io.flight.retry {
        let accepted = range.start;
        let Some(chunk) = src.get(range.clone()) else {
            return Poll::Ready(Err(io::ErrorKind::InvalidInput.into()));
        };
        let result = ready!(Pin::new(&mut *tls).poll_write(cx, chunk));
        let f = &mut tls.get_mut().flight;
        f.retry = None;
        f.failed = result.is_err();
        return Poll::Ready(result.map(|n| accepted + n));
    }
    if io.flight.completion.is_none() {
        ready!(io.drain(cx))?;
        if pending || src.len() < 2 * PLAIN || io.buf.len() == 1 {
            return Pin::new(tls).poll_write(cx, src);
        }
        // A short spill (e.g. four maximum AnyTLS PSHs leave 24 bytes)
        // fits the existing ciphertext bound. Keep longer runs aligned.
        const SPILL: usize = 64;
        let src = if src.len() <= BULK + SPILL {
            src
        } else {
            &src[..BULK]
        };
        io.flight.bytes = SPARE.take();
        io.flight
            .bytes
            .reserve_exact(src.len().min(BULK) + 4 * (RECORD - PLAIN));
        io.flight.collecting = true;
        let mut accepted = 0;
        let result = loop {
            let rest = &src[accepted..];
            tls.get_mut().flight.last = rest.len() <= PLAIN;
            // Five records are unavoidable past 64 KiB. Split the final
            // record and spill evenly, borrowing the last half for writev.
            let chunk = if src.len() > BULK && rest.len() > PLAIN && rest.len() <= PLAIN + SPILL {
                &rest[..rest.len() / 2]
            } else {
                rest
            };
            match Pin::new(&mut *tls).poll_write(cx, chunk) {
                Poll::Ready(Ok(n)) if n > 0 => {
                    accepted += n;
                    if accepted == src.len() {
                        break Ok(accepted);
                    }
                }
                Poll::Ready(Ok(_)) => break Err(io::ErrorKind::WriteZero.into()),
                Poll::Ready(Err(e)) => break Err(e),
                Poll::Pending => {
                    let f = &mut tls.get_mut().flight;
                    f.collecting = false;
                    f.retry = Some(accepted..accepted + chunk.len());
                    return Poll::Pending;
                }
            }
        };
        let f = &mut tls.get_mut().flight;
        f.collecting = false;
        f.completion = Some(result);
        // The vectored poll already registered this waker. Keep the BIO
        // receipt and owned suffix; the next write/flush/shutdown drains it.
        if std::mem::take(&mut f.armed) {
            return Poll::Pending;
        }
    }
    let io = tls.get_mut();
    ready!(io.drain(cx))?;
    let result = io.flight.completion.take().expect("completed SSL write");
    let result = result.and_then(|n| {
        (n <= src.len())
            .then_some(n)
            .ok_or(io::ErrorKind::InvalidInput.into())
    });
    io.flight.failed = result.is_err();
    Poll::Ready(result)
}

#[cfg(test)]
#[tokio::test]
async fn parked_bulk_tls_reader_releases_window_and_resumes() {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
    let (mut tx, rx) = tokio::io::duplex(128 << 10);
    let mut read = RecordReads::Buffered.wrap(rx);
    tx.write_all(&vec![8; 2 * RECORD + BULK]).await.unwrap();
    for len in [RECORD, RECORD, BULK] {
        assert_eq!(read.fill_buf().await.unwrap().len(), len);
        read.consume(len);
    }
    assert!(futures_util::poll!(std::pin::pin!(read.read_u8())).is_pending());
    assert!(read.buf.is_empty());
    tx.write_all(b"ok").await.unwrap();
    assert_eq!(read.read_u8().await.unwrap(), b'o');
    assert_eq!(read.buffer(), b"k");
    read.consume(1);
    let mut dst = vec![0; BULK];
    assert!(futures_util::poll!(std::pin::pin!(read.read(&mut dst))).is_pending());
    assert!(read.buf.is_empty());
}

#[cfg(test)]
#[test]
fn flush_reports_deferred_failure_and_poisons_later_writes() {
    let mut reader = RecordReads::Buffered.wrap(tokio::io::sink());
    reader.flight.completion = Some(Err(io::ErrorKind::ConnectionReset.into()));
    let mut cx = Context::from_waker(std::task::Waker::noop());
    let mut reader = Pin::new(&mut reader);
    assert!(
        matches!(reader.as_mut().poll_flush(&mut cx), Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::ConnectionReset)
    );
    assert!(
        matches!(reader.poll_write(&mut cx, b"!"), Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::BrokenPipe)
    );
}

#[cfg(test)]
#[tokio::test]
async fn parked_tls_readers_share_four_reusable_windows() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    let input = vec![9; 2 * RECORD + BULK];
    let mut streams = Vec::new();
    let mut windows = Vec::new();
    for _ in 0..4 {
        let (mut tx, rx) = tokio::io::duplex(input.len());
        let mut read = RecordReads::Buffered.wrap(rx);
        tx.write_all(&input).await.unwrap();
        for n in [RECORD, RECORD, BULK] {
            assert_eq!(read.fill_buf().await.unwrap().len(), n);
            read.consume(n);
        }
        windows.push(read.buf.as_ptr());
        streams.push((tx, read));
    }
    for _ in 0..6 {
        for (_, read) in &mut streams {
            assert!(futures_util::poll!(std::pin::pin!(read.fill_buf())).is_pending());
            assert!(read.buf.is_empty());
        }
        for (tx, read) in &mut streams {
            tx.write_all(&input[..BULK]).await.unwrap();
            assert_eq!(read.fill_buf().await.unwrap().len(), BULK);
            assert!(windows.contains(&read.buf.as_ptr()));
            read.consume(BULK);
        }
    }

    for (_, read) in &mut streams {
        assert!(futures_util::poll!(std::pin::pin!(read.fill_buf())).is_pending());
    }
    assert_eq!(READ_SPARE.with_borrow(Vec::len), 4);
}
