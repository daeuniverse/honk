//! Fixtures for tests of when a handshake publishes `TargetRequestSent`.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::AsyncWrite;
use tokio::io::DuplexStream;
use tokio::sync::oneshot;

use crate::runtime::flow_observation::{FlowContext, FlowEvent, FlowObserver, Milestone};

pub(super) type Events = Arc<parking_lot::Mutex<Vec<FlowEvent>>>;

pub(super) fn observed() -> (FlowObserver, Events) {
    let events = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let captured = Arc::clone(&events);
    let observer = FlowObserver::new(
        FlowContext {
            flow_id: uuid::Uuid::new_v4(),
            generation: 1,
            attempt_id: Some(uuid::Uuid::new_v4()),
            lookup_id: None,
            dns_purpose: "proxy_server",
        },
        Arc::new(move |_, event| captured.lock().push(event)),
    );
    (observer, events)
}

pub(super) fn milestones(events: &[FlowEvent], expected: Milestone) -> usize {
    events
        .iter()
        .filter(
            |event| matches!(event, FlowEvent::Milestone { milestone } if *milestone == expected),
        )
        .count()
}

/// Stop the sole short binary frame of this length before admitting any
/// of its bytes. Admission is signalled only after unmasking the exact payload.
pub(super) fn gated_ws_frame(
    expected: Vec<u8>,
) -> (
    Box<dyn super::AsyncReadWrite>,
    DuplexStream,
    oneshot::Receiver<()>,
    oneshot::Sender<()>,
) {
    assert!(expected.len() <= 125);
    let (client, peer) = tokio::io::duplex(4096);
    let (rd, inner) = tokio::io::split(client);
    let (seen, blocked) = oneshot::channel();
    let (release, open) = oneshot::channel();
    let gate = MaskedFrameGate {
        inner,
        expected,
        seen: Some(seen),
        open,
    };
    (Box::new(tokio::io::join(rd, gate)), peer, blocked, release)
}

#[derive(Debug)]
struct MaskedFrameGate {
    inner: tokio::io::WriteHalf<DuplexStream>,
    expected: Vec<u8>,
    seen: Option<oneshot::Sender<()>>,
    open: oneshot::Receiver<()>,
}

impl AsyncWrite for MaskedFrameGate {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if !self.open.is_terminated() && data.starts_with(&[0x82, 0x80 | self.expected.len() as u8])
        {
            assert!(
                data[6..]
                    .iter()
                    .enumerate()
                    .map(|(i, byte)| byte ^ data[2 + i % 4])
                    .eq(self.expected.iter().copied())
            );
            if let Some(seen) = self.seen.take() {
                seen.send(()).unwrap();
            }
            std::task::ready!(Pin::new(&mut self.open).poll(cx)).unwrap();
        }
        Pin::new(&mut self.inner).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
