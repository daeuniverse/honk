//! VMess ends its upload with an encrypted chunk, not a transport half-close.
//! Fence that write through buffered relays without closing their read sides
//! or turning ordinary flushes into network round trips.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, OnceLock, Weak};
use std::task::{Context, Poll, ready};
use tokio::sync::oneshot;

tokio::task_local! { static TERMINATOR: bool; }

pub(in crate::proxy) fn scope<F: Future>(future: F) -> impl Future<Output = F::Output> {
    TERMINATOR.scope(true, future)
}

pub(super) fn is_terminator() -> bool {
    TERMINATOR.try_with(|marked| *marked).unwrap_or(false)
}

pub(super) fn drive<T>(marked: bool, poll: impl FnOnce() -> T) -> T {
    TERMINATOR.sync_scope(marked, poll)
}

type Marker = (u64, oneshot::Sender<()>);
pub(super) type MarkerSlot = OnceLock<parking_lot::Mutex<Option<Marker>>>;

#[derive(Debug)]
pub(in crate::proxy) struct Reader {
    marker: Arc<MarkerSlot>,
}

impl Reader {
    fn terminator(&self, through: u64) -> Option<oneshot::Sender<()>> {
        let mut marker = self.marker.get()?.lock();
        if marker.as_ref()?.0 > through {
            return None;
        }
        marker.take().map(|(_, ack)| ack)
    }

    pub(in crate::proxy) async fn forward<E, F: Future<Output = Result<(), E>>>(
        &self,
        through: u64,
        frame: impl FnOnce(bool) -> F,
    ) -> Result<(), E> {
        if let Some(ack) = self.terminator(through) {
            scope(frame(true)).await?;
            let _ = ack.send(());
            Ok(())
        } else {
            frame(false).await
        }
    }
}

#[derive(Debug)]
pub(in crate::proxy) struct Writer {
    marker: Weak<MarkerSlot>,
    accepted: u64,
    pending: Option<oneshot::Receiver<()>>,
}

pub(in crate::proxy) fn pipe() -> (Writer, Reader) {
    // The worker owns the marker so
    // aborting it fails any outstanding acknowledgment even if the pipe lives.
    let marker = Arc::<MarkerSlot>::default();
    let writer = Writer {
        marker: Arc::downgrade(&marker),
        accepted: 0,
        pending: None,
    };
    (writer, Reader { marker })
}

impl Writer {
    pub(super) fn owner(&self) -> Weak<MarkerSlot> {
        self.marker.clone()
    }

    pub(super) fn unforwarded(&self, forwarded: u64) -> Option<u64> {
        self.accepted.checked_sub(forwarded)
    }

    pub(in crate::proxy) fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(rx) = &mut self.pending {
            if rx.is_terminated() || ready!(Pin::new(rx).poll(cx)).is_err() {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            self.pending = None;
        }
        Poll::Ready(Ok(()))
    }

    pub(in crate::proxy) fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        write: impl FnOnce(&mut Context<'_>) -> Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        if !is_terminator() {
            let n = ready!(write(cx))?;
            self.accepted += n as u64;
            return Poll::Ready(Ok(n));
        }
        ready!(self.poll_flush(cx))?;
        // Only one writer. Publish the last accepted byte under the same lock
        // the relay takes after its read, before it can forward this frame.
        let Some(slot) = self.marker.upgrade() else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        let mut marker = slot.get_or_init(Default::default).lock();
        let n = ready!(write(cx))?;
        if n != 0 {
            self.accepted += n as u64;
            let (ack, rx) = oneshot::channel();
            *marker = Some((self.accepted, ack));
            self.pending = Some(rx);
        }
        Poll::Ready(Ok(n))
    }
}

#[path = "ws_close_wire.rs"]
mod ws_close_wire;
use super::{AsyncReadWrite, ObservedWs, WsCarrier, WsError};

pub(super) async fn wrap_node_ws(
    node: &honk_config::node::Node,
    io: Box<dyn AsyncReadWrite>,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    if node.protocol() == honk_config::types::NodeProtocol::VMess {
        super::wrap_ws(node, ws_close_wire::WsCloseWire::new(io), false).await
    } else {
        super::wrap_ws(node, io, false).await
    }
}

pub(in crate::proxy) fn routed_vmess<F: Future>(
    routed: bool,
    dial: F,
) -> impl Future<Output = F::Output> {
    use futures_util::future::Either;
    if routed {
        Either::Left(crate::proxy::vmess::ROUTED_CARRIER.scope((), dial))
    } else {
        Either::Right(dial)
    }
}
type FlatVmessWire = ws_close_wire::WsCloseWire<Box<dyn AsyncReadWrite>>;

#[derive(Debug, Default, Copy, Clone)]
struct FlatWsEnd {
    forwarded: Option<u64>,
    rejected_terminator: bool,
}

impl WsCarrier for FlatVmessWire {
    type End = FlatWsEnd;
    const TRACK_PEER_END: bool = true;

    fn finish_upgrade(&mut self) {
        ws_close_wire::WsCloseWire::finish_upgrade(self);
    }

    fn completion(&self, clean: bool, forwarded: u64, rejected_terminator: bool) -> FlatWsEnd {
        FlatWsEnd {
            forwarded: (clean && self.eligible_close()).then_some(forwarded),
            rejected_terminator,
        }
    }

    fn shutdown_result(end: FlatWsEnd) -> io::Result<()> {
        if end.rejected_terminator {
            use tokio_tungstenite::tungstenite::error::ProtocolError;
            return Err(io::Error::other(WsError::Protocol(
                ProtocolError::SendAfterClosing,
            )));
        }
        Ok(())
    }

    fn omission(end: FlatWsEnd, pipe: &Writer) -> Option<io::Error> {
        let unforwarded = pipe.unforwarded(end.forwarded?)?;
        Some(io::Error::new(
            io::ErrorKind::BrokenPipe,
            WsOmission {
                owner: WsPeerEnd(pipe.owner()),
                unforwarded,
            },
        ))
    }
    fn restore_reset(error: io::Error) -> io::Error {
        ws_close_wire::restore_reset(error)
    }
}

#[derive(Debug)]
pub(in crate::proxy) struct WsPeerEnd(std::sync::Weak<MarkerSlot>);

#[derive(Debug, thiserror::Error)]
#[error("WebSocket peer closed with {unforwarded} accepted bytes unsent")]
struct WsOmission {
    owner: WsPeerEnd,
    unforwarded: u64,
}

impl WsPeerEnd {
    pub(in crate::proxy) fn for_stream(stream: &dyn AsyncReadWrite) -> Option<Self> {
        let ws = stream
            .as_any()
            .downcast_ref::<ObservedWs<FlatVmessWire>>()?;
        Some(Self(ws.pipe.owner()))
    }

    pub(in crate::proxy) fn omitted(
        &self,
        error: &io::Error,
        accepted_terminator_bytes: usize,
    ) -> bool {
        // Only this immediate socket can issue the error. Walking the source
        // chain could use a buffered descendant's completion as our own.
        error
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<WsOmission>())
            .is_some_and(|end| {
                self.0.ptr_eq(&end.owner.0)
                    && usize::try_from(end.unforwarded) == Ok(accepted_terminator_bytes)
            })
    }
}
