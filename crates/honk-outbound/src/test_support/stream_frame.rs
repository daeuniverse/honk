use super::ALLOCATOR;
use std::fmt::Debug;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, DuplexStream, ReadBuf};

/// The counters cover the whole process, and libtest's main thread still
/// allocates after it has spawned the test thread. Wait until it has parked.
fn wait_for_libtest() {
    let futex = format!("{} ", libc::SYS_futex);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !std::fs::read_to_string("/proc/self/syscall")
        .unwrap()
        .starts_with(&futex)
    {
        assert!(std::time::Instant::now() < deadline, "libtest did not park");
        std::thread::yield_now();
    }
}

/// The measured future may also construct an operation on its first poll.
/// Call this in a child process that runs only the measuring test.
pub(crate) async fn measure<T>(f: impl Future<Output = T>) -> (T, (usize, usize)) {
    wait_for_libtest();
    let region = stats_alloc::Region::new(ALLOCATOR);
    let value = f.await;
    let delta = region.change();
    (value, (delta.allocations, delta.reallocations))
}

pub(crate) async fn assert_flush(
    send: impl Future<Output = io::Result<()>>,
    mut peer: DuplexStream,
    expected: &[u8],
) {
    let mut send = std::pin::pin!(send);
    assert!(
        futures_util::poll!(send.as_mut()).is_pending(),
        "frame returned before physical flush"
    );
    let mut wire = vec![0; expected.len()];
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        tokio::try_join!(send, async { peer.read_exact(&mut wire).await.map(drop) })
    })
    .await
    .expect("flush did not resume")
    .unwrap();
    assert_eq!(wire, expected);
}

#[derive(Debug, Default)]
pub(crate) struct ReadStats {
    pub(crate) polls: AtomicUsize,
    pub(crate) last_dst: AtomicUsize,
    pub(crate) largest_offer: AtomicUsize,
}

#[derive(Debug)]
struct Reader<R>(R, Arc<ReadStats>);

pub(crate) fn observed_read<R: AsyncRead + Unpin + Debug>(
    reader: R,
) -> (impl AsyncRead + Unpin + Debug, Arc<ReadStats>) {
    let stats = Arc::new(ReadStats::default());
    (Reader(reader, Arc::clone(&stats)), stats)
}

impl<R: AsyncRead + Unpin> AsyncRead for Reader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.1.polls.fetch_add(1, Ordering::Relaxed);
        self.1.last_dst.store(
            buf.filled().as_ptr().wrapping_add(buf.filled().len()) as usize,
            Ordering::Relaxed,
        );
        self.1
            .largest_offer
            .fetch_max(buf.remaining(), Ordering::Relaxed);
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}
