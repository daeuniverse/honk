use super::*;
use crate::test_support::run_exact_in_child;
use stats_alloc::{INSTRUMENTED_SYSTEM, Region};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

struct Window<'a> {
    bytes: &'a [u8],
    visible: &'a AtomicBool,
    eof: &'a AtomicBool,
}
impl AsyncRead for Window<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.visible.load(Ordering::Relaxed) && !self.bytes.is_empty() {
            let n = buf.remaining().min(self.bytes.len());
            let (head, tail) = self.bytes.split_at(n);
            buf.put_slice(head);
            self.bytes = tail;
            Poll::Ready(Ok(()))
        } else if self.eof.load(Ordering::Relaxed) {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    }
}

pub(crate) fn isolated() -> bool {
    run_exact_in_child(
        "HONK_P2_REMOTE_HEAP_CHILD",
        "control::netstack::remote::tests::download::remote_relay_heap_lifecycle",
    )
}

pub(crate) async fn warm_download(
    wr: impl DownloadSink + Send + Unpin,
    mut consume: impl FnMut(bool) -> Vec<u8>,
) {
    let visible = AtomicBool::new(false);
    let eof = AtomicBool::new(false);
    let payload = [0x5e; 24 << 10];
    let (mut uplink, rd) = tokio::io::duplex(16);
    let rd = tokio::io::BufReader::new(rd);
    let reply = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let calls = Arc::clone(&reply);
    let progress = RelayProgress {
        upload: Default::default(),
        download: Default::default(),
        outbound: None,
        first_response: Some(Arc::new(move || {
            calls.fetch_add(1, Ordering::Relaxed);
        })),
        on_transfer: None,
    };
    let proxy = tokio::io::join(
        Window {
            bytes: &payload,
            visible: &visible,
            eof: &eof,
        },
        tokio::io::sink(),
    );
    let addr = ([127, 0, 0, 1], 443).into();
    let mut relay = std::pin::pin!(relay_remote_tcp(
        (rd, wr),
        proxy,
        (addr, addr),
        &progress,
        || 0
    ));
    let mut cx = Context::from_waker(std::task::Waker::noop());
    assert!(relay.as_mut().poll(&mut cx).is_pending());
    visible.store(true, Ordering::Relaxed);
    let region = Region::new(&INSTRUMENTED_SYSTEM);
    let pending = relay.as_mut().poll(&mut cx);
    let delta = region.change();
    assert!(pending.is_pending());
    assert_eq!(reply.load(Ordering::Relaxed), 1);
    assert_eq!(
        (delta.allocations, delta.reallocations),
        (0, 0),
        "warm download allocated intermediate storage"
    );
    assert_eq!(consume(false), payload);
    eof.store(true, Ordering::Relaxed);
    uplink.shutdown().await.unwrap();
    assert!(relay.as_mut().poll(&mut cx).is_pending());
    assert!(consume(true).is_empty());
    let stats = relay.await.unwrap();
    assert_eq!(stats.proxy_to_client, payload.len() as u64);
    assert_eq!(stats.total_bytes, stats.proxy_to_client);
    println!(
        "P2_REMOTE_WARM downloaded={} allocations={} reallocations={}",
        stats.proxy_to_client, delta.allocations, delta.reallocations
    );
}
