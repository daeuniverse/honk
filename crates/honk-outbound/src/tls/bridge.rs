//! The BIO owns the carrier from ClientHello onwards. Only the waker is poll-local.
use super::RecordReader;
use boring::ssl::{
    ConnectConfiguration, Error, ErrorCode, HandshakeError, MidHandshakeSslStream, ShutdownState,
    SslRef, SslStream,
};
use std::future::poll_fn;
use std::io::{self, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::pin::Pin;
use std::task::{Context, Poll, Waker, ready};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream as Tcp;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TlsStep {
    Bytes(usize),
    Eof,
    WantRead,
    WantWrite,
}

pub(crate) type IoPoll<T> = Poll<io::Result<T>>;
const RETRIES: usize = 8;

// A refusal can carry the same kind as a transient OS error.
pub(crate) fn bare_transient(e: &io::Error) -> bool {
    e.get_ref().is_none() && matches!(e.kind(), ErrorKind::Interrupted | ErrorKind::WouldBlock)
}

// Only Pending promises a registered waiter. The stock BIO treats EINTR as fatal.
pub(super) fn poll_io<T>(
    cx: &mut Context<'_>,
    mut poll: impl FnMut(&mut Context<'_>) -> IoPoll<T>,
) -> IoPoll<T> {
    for _ in 0..RETRIES {
        match poll(cx) {
            Poll::Ready(Err(e)) if bare_transient(&e) => {
                if e.kind() == ErrorKind::WouldBlock {
                    break;
                }
            }
            result => return result,
        }
    }
    cx.waker().wake_by_ref();
    Poll::Pending
}

#[derive(Debug)]
struct Bio<S> {
    io: RecordReader<S>,
    waker: Option<Waker>,
    blocked: Option<ErrorCode>,
}

pub(crate) fn tcp_io(mut op: impl FnMut() -> io::Result<usize>) -> io::Result<usize> {
    loop {
        match op() {
            Err(e) if bare_transient(&e) && e.kind() == ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

impl<S: Unpin> Bio<S> {
    fn run<T>(
        &mut self,
        direction: ErrorCode,
        mut poll: impl FnMut(Pin<&mut RecordReader<S>>, &mut Context<'_>) -> IoPoll<T>,
    ) -> io::Result<T> {
        let mut cx = Context::from_waker(self.waker.as_ref().expect("BIO outside TLS poll"));
        match poll_io(&mut cx, |cx| poll(Pin::new(&mut self.io), cx)) {
            Poll::Ready(result) => result,
            Poll::Pending => {
                self.blocked = Some(direction);
                Err(ErrorKind::WouldBlock.into())
            }
        }
    }
}

impl<S: AsyncRead + Unpin> Read for Bio<S> {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if self.io.sync.is_some() {
            return tcp_io(|| self.io.sync_read(dst));
        }
        self.run(ErrorCode::WANT_READ, |io, cx| {
            let mut buf = ReadBuf::new(dst);
            ready!(io.poll_read(cx, &mut buf))?;
            Poll::Ready(Ok(buf.filled().len()))
        })
    }
}

impl<S: AsyncWrite + Unpin> Write for Bio<S> {
    fn write(&mut self, src: &[u8]) -> io::Result<usize> {
        let n = match &mut self.io.sync {
            Some((tcp, _)) => tcp_io(|| tcp.write(src)),
            None => self.run(ErrorCode::WANT_WRITE, |io, cx| io.poll_write(cx, src)),
        }?;
        match n {
            0 if !src.is_empty() => Err(ErrorKind::WriteZero.into()),
            n => Ok(n),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.io.sync.is_some() {
            return Ok(());
        }
        self.run(ErrorCode::WANT_WRITE, |io, cx| io.poll_flush(cx))
    }
}

// A BIO wait is armed in the *carrier* direction, even when SSL_read wants
// write or SSL_write wants read. WANT without a BIO wait may just be control
// traffic. Retry it locally, without reporting any application progress.
fn retry(
    err: &Error,
    blocked: Option<ErrorCode>,
    cx: Option<&Context<'_>>,
    budget: &mut usize,
) -> Poll<bool> {
    match err.code() {
        ErrorCode::WANT_READ | ErrorCode::WANT_WRITE => match err.io_error() {
            Some(e) if !bare_transient(e) => Poll::Ready(false),
            Some(e) if cx.is_none() && e.kind() == ErrorKind::WouldBlock => Poll::Pending,
            _ if blocked == Some(err.code()) => Poll::Pending,
            _ if *budget > 0 => {
                *budget -= 1;
                Poll::Ready(true)
            }
            _ => {
                if let Some(cx) = cx {
                    cx.waker().wake_by_ref();
                }
                Poll::Pending
            }
        },
        _ if err.would_block() => Poll::Pending, // async SSL callback
        _ => Poll::Ready(false),
    }
}

pub(crate) async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
    cfg: ConnectConfiguration,
    domain: &str,
    io: RecordReader<S>,
    protocol: &str,
) -> anyhow::Result<TlsStream<S>> {
    let context = || format!("{protocol} handshake with {domain} failed");
    let ssl = cfg
        .into_ssl(domain)
        .map_err(|e| anyhow::anyhow!("{}: TLS stream setup failed {e}", context()))?;
    let mut pending = Some(ssl.setup_connect(Bio {
        io,
        waker: None,
        blocked: None,
    }));
    poll_fn(|cx| {
        let mut budget = RETRIES;
        loop {
            // handshake consumes the stream: unwind drops both wakers with
            // it. Never put an armed MidHandshakeSslStream back in the future.
            let mut mid = pending.take().expect("completed TLS handshake");
            mid.get_mut().waker = Some(cx.waker().clone());
            mid.ssl_mut().set_task_waker(Some(cx.waker().clone()));
            let mut mid = match mid.handshake() {
                Ok(mut inner) => {
                    inner.get_mut().waker = None;
                    inner.ssl_mut().set_task_waker(None);
                    return Poll::Ready(Ok(TlsStream {
                        inner,
                        pending_write: None,
                        fatal: false,
                        close: Close::Open,
                    }));
                }
                Err(HandshakeError::Failure(mid) | HandshakeError::WouldBlock(mid)) => mid,
                Err(e) => return Poll::Ready(Err(anyhow::anyhow!("{}: {e}", context()))),
            };
            mid.get_mut().waker = None;
            mid.ssl_mut().set_task_waker(None);
            let blocked = mid.get_mut().blocked.take();
            let err = mid.error();
            match retry(err, blocked, Some(cx), &mut budget) {
                Poll::Ready(false) => {}
                action => {
                    pending = Some(mid);
                    ready!(action);
                    continue;
                }
            }
            return Poll::Ready(Err(handshake_error(mid, domain, context())));
        }
    })
    .await
}

fn handshake_error<S>(
    mid: MidHandshakeSslStream<Bio<S>>,
    domain: &str,
    context: String,
) -> anyhow::Error {
    // SSL_get0_ech_retry_configs asserts on any other failure.
    if mid.error().ssl_error().is_some_and(|s| {
        s.errors().iter().any(|e| {
            e.library_reason(boring_sys::ERR_LIB_SSL) == Some(boring_sys::SSL_R_ECH_REJECTED)
        })
    }) && mid.ssl().get_ech_retry_configs().is_some()
    {
        tracing::debug!(
            sni = domain,
            "ECH rejected; server offered retry ECH configs (not persisted)"
        );
    }
    if let Some(err) = mid.error().io_error() {
        if let Some(cause) = crate::proxy::retain_typed_io_error(err) {
            return anyhow::Error::new(cause).context(context);
        }
        let summary = format!("{context}: {err}");
        let cause = mid.into_error().into_io_error().expect("BIO error");
        return anyhow::Error::new(cause).context(summary);
    }
    anyhow::anyhow!("{context}: {}", HandshakeError::Failure(mid))
}

#[derive(Debug, PartialEq)]
enum Close {
    Open,
    Sending,
    Sent,
}

/// TLS client stream produced by [`super::TlsConnector::connect`].
#[derive(Debug)]
pub struct TlsStream<S> {
    inner: SslStream<Bio<S>>,
    pub(super) pending_write: Option<usize>,
    fatal: bool,
    close: Close,
}

struct Active<'a, S>(&'a mut SslStream<Bio<S>>, bool);

impl<S> Drop for Active<'_, S> {
    fn drop(&mut self) {
        if self.1 {
            self.0.get_mut().waker = None;
            self.0.ssl_mut().set_task_waker(None);
        }
    }
}

impl<S> TlsStream<S> {
    pub fn ssl(&self) -> &SslRef {
        self.inner.ssl()
    }

    pub fn ssl_mut(&mut self) -> &mut SslRef {
        self.inner.ssl_mut()
    }

    pub fn get_ref(&self) -> &RecordReader<S> {
        &self.inner.get_ref().io
    }

    pub fn get_mut(&mut self) -> &mut RecordReader<S> {
        &mut self.inner.get_mut().io
    }

    #[cfg(feature = "rprx")]
    pub(crate) fn mark_sent(&mut self)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let state = self.inner.get_shutdown();
        self.inner.set_shutdown(state | ShutdownState::SENT);
    }

    fn drive<T>(
        &mut self,
        cx: Option<&Context<'_>>,
        mut op: impl FnMut(&mut SslStream<Bio<S>>) -> Result<T, Error>,
    ) -> IoPoll<T> {
        let active = Active(&mut self.inner, cx.is_some());
        if let Some(cx) = cx {
            active.0.get_mut().waker = Some(cx.waker().clone());
            active.0.ssl_mut().set_task_waker(Some(cx.waker().clone()));
        }
        let mut budget = RETRIES;
        loop {
            active.0.get_mut().blocked = None;
            let err = match op(active.0) {
                Ok(value) => return Poll::Ready(Ok(value)),
                Err(err) => err,
            };
            let blocked = &mut active.0.get_mut().blocked;
            match retry(&err, *blocked, cx, &mut budget) {
                Poll::Ready(true) => continue,
                Poll::Pending => {
                    blocked.get_or_insert(err.code());
                    return Poll::Pending;
                }
                _ => {}
            }
            if matches!(err.code(), ErrorCode::SSL | ErrorCode::SYSCALL) || err.io_error().is_some()
            {
                self.fatal = true;
            }
            return Poll::Ready(Err(err.into_io_error().unwrap_or_else(io::Error::other)));
        }
    }
}

// A refused transfer returns the intact stream. Only a failing Tokio socket
// conversion consumes the descriptor and cannot return an owner.
pub(super) type Handoff<S, T = S> = Result<T, (Option<Box<S>>, io::Error)>;
impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream<S> {
    fn handoff(self, allowed: impl FnOnce(&Self) -> bool) -> Handoff<Self> {
        if self.pending_write.is_some() || self.get_ref().has_flight() || !allowed(&self) {
            return Err((Some(Box::new(self)), ErrorKind::InvalidInput.into()));
        }
        Ok(self)
    }
    /// The restore closure retains the carrier's observer and activation state.
    pub fn into_sync<R>(self, split: impl FnOnce(S) -> (Tcp, R)) -> Handoff<Self>
    where
        R: FnOnce(Tcp) -> S + Send + Sync + 'static,
    {
        let mut tls = self.handoff(|s| s.get_ref().inner.is_some())?;
        let io = tls.get_mut();
        let (tcp, restore) = split(io.inner.take().unwrap());
        io.sync = Some((tcp.into_std().map_err(|e| (None, e))?, Box::new(restore)));
        io.unpark();
        Ok(tls)
    }
    pub fn restore_async(self) -> Handoff<Self> {
        let mut tls = self.handoff(|s| s.socket_ref().is_some())?;
        let io = tls.get_mut();
        let (tcp, restore) = io.sync.take().unwrap();
        io.inner = Some(restore(Tcp::from_std(tcp).map_err(|e| (None, e))?));
        Ok(tls)
    }
    pub fn into_raw_tcp(self) -> Handoff<Self, (TcpStream, Vec<u8>)> {
        let mut tls = self.handoff(|s| s.socket_ref().is_some() && s.ssl().pending() == 0)?;
        let io = tls.get_mut();
        Ok((io.sync.take().unwrap().0, io.buffer().to_vec()))
    }
    pub fn socket_ref(&self) -> Option<&TcpStream> {
        self.get_ref().sync.as_ref().map(|s| &s.0)
    }
    pub fn has_buffered_input(&self) -> bool {
        self.ssl().pending() > 0 || !self.get_ref().buffer().is_empty()
    }
    pub fn buffered_bytes(&self) -> usize {
        self.get_ref().buffered_bytes()
    }
    fn step(&mut self, op: impl FnOnce(&mut Self) -> IoPoll<usize>) -> io::Result<TlsStep> {
        self.socket_ref().ok_or(ErrorKind::InvalidInput)?;
        let outcome = op(self)?;
        let blocked = self.inner.get_ref().blocked;
        Ok(match outcome {
            Poll::Ready(0) => TlsStep::Eof,
            Poll::Ready(n) => TlsStep::Bytes(n),
            Poll::Pending if blocked == Some(ErrorCode::WANT_READ) => TlsStep::WantRead,
            Poll::Pending => TlsStep::WantWrite,
        })
    }
    pub fn try_read_step(&mut self, dst: &mut [u8]) -> io::Result<TlsStep> {
        if dst.is_empty() {
            return Ok(TlsStep::Bytes(0));
        }
        self.step(|s| s.read(None, dst))
    }
    pub fn try_write_step(&mut self, src: &[u8]) -> io::Result<TlsStep> {
        if src.is_empty() && self.pending_write.is_none() {
            return Ok(TlsStep::Bytes(0));
        }
        self.step(|s| s.write(None, &src[..src.len().min(16 << 10)]))
    }
    pub fn try_shutdown_step(&mut self) -> io::Result<TlsStep> {
        self.step(|s| s.close(None).map_ok(|_| 0))
    }
    // Moving the receive window is allowed; changing the pending prefix is not.
    fn write(&mut self, cx: Option<&Context<'_>>, src: &[u8]) -> IoPoll<usize> {
        let len = self.pending_write.unwrap_or(src.len());
        let chunk = src.get(..len).ok_or(ErrorKind::InvalidInput)?;
        let result = self.drive(cx, |s| s.ssl_write(chunk));
        self.pending_write = result.is_pending().then_some(len);
        result
    }
    fn read(&mut self, cx: Option<&Context<'_>>, dst: &mut [u8]) -> IoPoll<usize> {
        self.drive(cx, |s| match s.ssl_read(dst) {
            Err(e) if e.code() == ErrorCode::ZERO_RETURN => Ok(0),
            Err(e) if e.code() == ErrorCode::SYSCALL && e.io_error().is_none() => Ok(0),
            result => result,
        })
    }
    fn write_idle(&self) -> io::Result<()> {
        self.pending_write
            .is_none()
            .then_some(())
            .ok_or(ErrorKind::InvalidInput.into())
    }
    fn close(&mut self, mut cx: Option<&mut Context<'_>>) -> IoPoll<()> {
        self.write_idle()?;
        if self.close == Close::Open {
            if let Some(cx) = cx.as_deref_mut() {
                ready!(self.get_mut().finish_flight(cx))?;
            }
            // Vision seals without sending. A real close sets SENT *before*
            // finishing a blocked alert, so only check it on first entry.
            self.close = if self.inner.get_shutdown().contains(ShutdownState::SENT) {
                Close::Sent
            } else {
                Close::Sending
            };
        }
        if !self.fatal && self.close == Close::Sending {
            ready!(self.drive(cx.as_deref(), |s| match s.shutdown() {
                Ok(_) => Ok(()),
                Err(e) if e.code() == ErrorCode::ZERO_RETURN => Ok(()),
                Err(e) => Err(e),
            }))?;
            self.close = Close::Sent;
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> IoPoll<()> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // SSL_read returns at most one plaintext record.
        let dst = buf.initialize_unfilled_to(buf.remaining().min(16 << 10));
        let n = ready!(self.read(Some(cx), dst))?;
        buf.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsStream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, src: &[u8]) -> IoPoll<usize> {
        self.write(Some(cx), src)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> IoPoll<()> {
        self.write_idle()?;
        let io = self.get_mut().get_mut();
        poll_io(cx, |cx| Pin::new(&mut *io).poll_flush(cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> IoPoll<()> {
        let this = self.get_mut();
        ready!(this.close(Some(cx)))?;
        poll_io(cx, |cx| Pin::new(this.get_mut()).poll_shutdown(cx))
    }
}
