use super::RecordReads;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, ReadBuf};

const RECORD: usize = 18 * 1024 + 5;
const BULK: usize = 64 * 1024;

/// Below BoringSSL, grow only after consecutive saturated carrier reads.
#[derive(Debug)]
pub struct RecordReader<S> {
    inner: S,
    buf: Box<[u8]>,
    pos: usize,
    end: usize,
    full: u8,
}

impl<S> RecordReader<S> {
    pub(super) fn new(inner: S, reads: RecordReads) -> Self {
        let size = match reads {
            RecordReads::Exact => 1,
            RecordReads::Buffered => RECORD,
        };
        Self {
            inner,
            buf: vec![0; size].into_boxed_slice(),
            pos: 0,
            end: 0,
            full: 0,
        }
    }
    pub fn get_ref(&self) -> &S {
        &self.inner
    }
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }
    pub fn buffer(&self) -> &[u8] {
        &self.buf[self.pos..self.end]
    }
}

impl<S: AsyncRead + Unpin> AsyncBufRead for RecordReader<S> {
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        let this = self.get_mut();
        if this.pos == this.end {
            if this.full == 2 {
                this.buf = vec![0; BULK].into_boxed_slice();
                this.full = 0;
            }
            let mut buf = ReadBuf::new(&mut this.buf);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut buf))?;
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
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // Vision always bypasses the buffer for a nonempty read.
        if self.buffer().is_empty() && out.remaining() >= self.buf.len() {
            return Pin::new(&mut self.inner).poll_read(cx, out);
        }
        let data = ready!(self.as_mut().poll_fill_buf(cx))?;
        let n = out.remaining().min(data.len());
        out.put_slice(&data[..n]);
        self.consume(n);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RecordReader<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}
