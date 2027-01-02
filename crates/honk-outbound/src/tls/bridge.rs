//! The BIO owns the carrier from ClientHello onwards. Only the waker is poll-local.
use super::RecordReader;
use boring::ssl::{
    ConnectConfiguration, Error, ErrorCode, HandshakeError, MidHandshakeSslStream, ShutdownState,
    SslRef, SslStream,
};
use std::future::poll_fn;
use std::io::{self, ErrorKind, Read, Write};
use std::pin::Pin;
use std::task::{Context, Poll, Waker, ready};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const RETRIES: usize = 8;

// A refusal can carry the same kind as a transient OS error.
pub(super) fn bare_transient(e: &io::Error) -> bool {
    e.get_ref().is_none() && matches!(e.kind(), ErrorKind::Interrupted | ErrorKind::WouldBlock)
}

// Only Pending promises a registered waiter. The stock BIO treats EINTR as fatal.
pub(super) fn poll_io<T>(
    cx: &mut Context<'_>,
    mut poll: impl FnMut(&mut Context<'_>) -> Poll<io::Result<T>>,
) -> Poll<io::Result<T>> {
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

impl<S: Unpin> Bio<S> {
    fn run<T>(
        &mut self,
        direction: ErrorCode,
        mut poll: impl FnMut(Pin<&mut RecordReader<S>>, &mut Context<'_>) -> Poll<io::Result<T>>,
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
        self.run(ErrorCode::WANT_READ, |io, cx| {
            let mut buf = ReadBuf::new(dst);
            ready!(io.poll_read(cx, &mut buf))?;
            Poll::Ready(Ok(buf.filled().len()))
        })
    }
}

impl<S: AsyncWrite + Unpin> Write for Bio<S> {
    fn write(&mut self, src: &[u8]) -> io::Result<usize> {
        match self.run(ErrorCode::WANT_WRITE, |io, cx| io.poll_write(cx, src))? {
            0 if !src.is_empty() => Err(ErrorKind::WriteZero.into()),
            n => Ok(n),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.run(ErrorCode::WANT_WRITE, |io, cx| io.poll_flush(cx))
    }
}

// A BIO wait is armed in the *carrier* direction, even when SSL_read wants
// write or SSL_write wants read. WANT without a BIO wait may just be control
// traffic. Retry it locally, without reporting any application progress.
fn retry(
    err: &Error,
    blocked: Option<ErrorCode>,
    cx: &Context<'_>,
    budget: &mut usize,
) -> Poll<bool> {
    match err.code() {
        ErrorCode::WANT_READ | ErrorCode::WANT_WRITE => match err.io_error() {
            Some(e) if !bare_transient(e) => Poll::Ready(false),
            _ if blocked == Some(err.code()) => Poll::Pending,
            _ if *budget > 0 => {
                *budget -= 1;
                Poll::Ready(true)
            }
            _ => {
                cx.waker().wake_by_ref();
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
            match retry(err, blocked, cx, &mut budget) {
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
    fatal: bool,
    close: Close,
}

struct Active<'a, S>(&'a mut SslStream<Bio<S>>);

impl<S> Drop for Active<'_, S> {
    fn drop(&mut self) {
        self.0.get_mut().waker = None;
        self.0.ssl_mut().set_task_waker(None);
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
        cx: &Context<'_>,
        mut op: impl FnMut(&mut SslStream<Bio<S>>) -> Result<T, Error>,
    ) -> Poll<io::Result<T>> {
        let active = Active(&mut self.inner);
        active.0.get_mut().waker = Some(cx.waker().clone());
        active.0.ssl_mut().set_task_waker(Some(cx.waker().clone()));
        let mut budget = RETRIES;
        loop {
            active.0.get_mut().blocked = None;
            let err = match op(active.0) {
                Ok(value) => return Poll::Ready(Ok(value)),
                Err(err) => err,
            };
            if ready!(retry(&err, active.0.get_ref().blocked, cx, &mut budget)) {
                continue;
            }
            if matches!(err.code(), ErrorCode::SSL | ErrorCode::SYSCALL) || err.io_error().is_some()
            {
                self.fatal = true;
            }
            return Poll::Ready(Err(err.into_io_error().unwrap_or_else(io::Error::other)));
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // SSL_read returns at most one plaintext record.
        let dst = buf.initialize_unfilled_to(buf.remaining().min(16 << 10));
        let n = ready!(self.drive(cx, |s| match s.ssl_read(dst) {
            Err(e) if e.code() == ErrorCode::ZERO_RETURN => Ok(0),
            Err(e) if e.code() == ErrorCode::SYSCALL && e.io_error().is_none() => Ok(0),
            result => result,
        }))?;
        buf.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        src: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.drive(cx, |s| s.ssl_write(src))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let io = self.get_mut().get_mut();
        poll_io(cx, |cx| Pin::new(&mut *io).poll_flush(cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.close == Close::Open {
            ready!(this.get_mut().finish_flight(cx))?;
            // Vision seals without sending. A real close sets SENT *before*
            // finishing a blocked alert, so only check it on first entry.
            this.close = if this.inner.get_shutdown().contains(ShutdownState::SENT) {
                Close::Sent
            } else {
                Close::Sending
            };
        }
        if !this.fatal && this.close == Close::Sending {
            ready!(this.drive(cx, |s| match s.shutdown() {
                Ok(_) => Ok(()),
                Err(e) if e.code() == ErrorCode::ZERO_RETURN => Ok(()),
                Err(e) => Err(e),
            }))?;
            this.close = Close::Sent;
        }
        poll_io(cx, |cx| Pin::new(this.get_mut()).poll_shutdown(cx))
    }
}
