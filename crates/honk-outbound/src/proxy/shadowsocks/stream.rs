//! Inline Shadowsocks TCP. Buffered readers borrow authenticated staging bytes;
//! ordinary readers can decrypt directly into the caller's buffer.
pub(crate) mod codec;
use super::{
    AeadCipher, CipherKind, RELAY_BATCH, decrypt_batch, hkdf_sha1_derive, seal_chunks_into,
};
use crate::proxy::AsyncReadWrite;
use crate::transport_quality::tcp::TcpPressure;
use codec::Codec;
pub(super) use codec::Stage;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncBufRead, AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

const SEND_BUF_CAP: usize = RELAY_BATCH + 8192;
const RECV_BUF_CAP: usize = SEND_BUF_CAP;

pub(crate) trait SsTransport: AsyncRead + AsyncWrite + Unpin + Send + 'static {
    fn socket(&self) -> Option<&TcpStream> {
        None
    }
}
impl SsTransport for TcpStream {
    fn socket(&self) -> Option<&TcpStream> {
        Some(self)
    }
}
impl SsTransport for Box<dyn AsyncReadWrite> {}

pub(crate) struct SsStream<T> {
    pub(crate) inner: T,
    pub(crate) pressure: TcpPressure,
    pub(crate) codec: Codec,
}

impl<T: SsTransport> SsStream<T> {
    pub(super) fn initial(inner: T, cipher: AeadCipher, nonce: [u8; 12], stage: Stage) -> Self {
        let pressure = inner.socket().map(TcpPressure::new).unwrap_or_default();
        Self {
            inner,
            pressure,
            codec: Codec::new(cipher, nonce, stage),
        }
    }

    #[cfg(test)]
    fn new(
        inner: T,
        send: AeadCipher,
        nonce: [u8; 12],
        recv: AeadCipher,
        recv_nonce: [u8; 12],
    ) -> Self {
        let mut s = Self::initial(inner, send, nonce, Stage::Body);
        s.codec.recv_cipher = Some(recv);
        s.codec.recv_nonce = recv_nonce;
        s.codec.peer_authenticated = true;
        s
    }

    fn observe_pressure(&mut self) {
        if self.codec.peer_authenticated
            && let Some(socket) = self.inner.socket()
        {
            self.pressure.observe(socket);
        }
    }

    fn poll_staged(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let c = &mut self.codec;
        if c.pending() != 0 {
            return Poll::Ready(Ok(()));
        }
        let mut buf = std::mem::take(&mut c.recv_buf);
        buf.resize(RECV_BUF_CAP, 0);
        for _ in 0..8 {
            c.check_error()?;
            let mut read = ReadBuf::new(c.space(&mut buf));
            match Pin::new(&mut self.inner).poll_read(cx, &mut read) {
                Poll::Pending => {
                    if c.carry != 0 {
                        c.recv_buf = buf;
                    }
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => {
                    c.carry = 0;
                    c.recv_pending_len = None;
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(())) => {}
            }
            let n = read.filled().len();
            if n == 0 {
                return Poll::Ready(c.eof());
            }
            c.decode::<true>(&mut buf[..c.carry + n])?;
            c.recv_buf = buf;
            if c.pending() != 0 {
                self.observe_pressure();
                return Poll::Ready(Ok(()));
            }
            c.consume(0);
            buf = std::mem::take(&mut c.recv_buf);
        }
        c.recv_buf = buf;
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl<T> std::fmt::Debug for SsStream<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SsStream")
            .field("plain_pending", &self.codec.pending())
            .finish_non_exhaustive()
    }
}

impl<T: SsTransport> AsyncBufRead for SsStream<T> {
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        let this = self.get_mut();
        ready!(this.poll_staged(cx))?;
        let c = &this.codec;
        Poll::Ready(Ok(&c.recv_buf[c.plain_start..c.plain_end]))
    }
    fn consume(self: Pin<&mut Self>, amt: usize) {
        self.get_mut().codec.consume(amt);
    }
}

impl<T: SsTransport> AsyncRead for SsStream<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        let c = &mut this.codec;
        if c.pending() == 0 && c.carry == 0 {
            c.check_error()?;
            let buf = out.initialize_unfilled();
            let mut read = ReadBuf::new(c.space(buf));
            match Pin::new(&mut this.inner).poll_read(cx, &mut read) {
                Poll::Ready(Ok(())) => {}
                idle => {
                    c.recv_buf = Vec::new();
                    return idle;
                }
            }
            let n = read.filled().len();
            if n == 0 {
                return Poll::Ready(c.eof());
            }
            if let Err(e) = c.decode::<false>(&mut buf[..n]) {
                c.recv_buf = Vec::new();
                return Poll::Ready(Err(e));
            }
            if c.carry != 0 {
                c.recv_buf.resize(RECV_BUF_CAP, 0);
                c.recv_buf[..c.carry].copy_from_slice(&buf[c.carry_start..n]);
                #[cfg(test)]
                super::CARRY_BYTES.set(super::CARRY_BYTES.get() + c.carry);
            }
            c.carry_start = 0;
            let len = std::mem::take(&mut c.plain_end);
            if len != 0 {
                this.observe_pressure();
                out.advance(len);
                return Poll::Ready(Ok(()));
            }
        }
        ready!(this.poll_staged(cx))?;
        let c = &mut this.codec;
        let n = c.pending().min(out.remaining());
        out.put_slice(&c.recv_buf[c.plain_start..c.plain_start + n]);
        #[cfg(test)]
        tests::STAGING_TO_CALLER.set(tests::STAGING_TO_CALLER.get() + n);
        c.consume(n);
        Poll::Ready(Ok(()))
    }
}
impl<T: SsTransport> AsyncWrite for SsStream<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        ready!(this.poll_flush_ciphertext(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Leave room for length records and tags. Only explicit flush cools the batch.
        let accepted = buf.len().min(RELAY_BATCH);
        this.codec.seal_pending(&buf[..accepted])?;
        // Best-effort immediate flush; unwritten ciphertext stays buffered.
        let _ = this.poll_flush_ciphertext(cx);
        Poll::Ready(Ok(accepted))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        ready!(this.poll_flush_ciphertext(cx))?;
        this.codec.send_buf = Vec::new();
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.as_mut().poll_flush(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<T: SsTransport> SsStream<T> {
    /// Drive the sealed buffer toward the carrier. `Ok(())` means fully
    /// drained (buffer reset).
    fn poll_flush_ciphertext(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.codec.send_off < self.codec.send_buf.len() {
            let n = match Pin::new(&mut self.inner)
                .poll_write(cx, &self.codec.send_buf[self.codec.send_off..])
            {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ss stream write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            };
            self.codec.send_off += n;
            self.observe_pressure();
        }
        self.codec.send_buf.clear();
        self.codec.send_off = 0;
        Poll::Ready(Ok(()))
    }
}

// All supported master keys and salts are either 16 or 32 bytes.
pub(super) fn fixed_key(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    out[..bytes.len()].copy_from_slice(bytes);
    out
}

pub(crate) async fn write_all_sealed<W: AsyncWrite + Unpin + ?Sized>(
    inner: &mut W,
    cipher: &AeadCipher,
    nonce: &mut [u8],
    payload: &[u8],
) -> anyhow::Result<()> {
    let mut out = Vec::with_capacity(payload.len() + 4096);
    seal_chunks_into(cipher, nonce, payload, &mut out)?;
    inner.write_all(&out).await?;
    Ok(())
}

#[cfg(test)]
mod tests;
