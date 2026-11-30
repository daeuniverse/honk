use super::*;
use crate::relay::{self, DownloadSink, RelayProgress};

fn progress(first: Arc<AtomicUsize>) -> RelayProgress {
    RelayProgress {
        upload: Default::default(),
        download: Default::default(),
        outbound: None,
        first_response: Some(Arc::new(move || {
            first.fetch_add(1, Ordering::Relaxed);
        })),
        on_transfer: None,
    }
}
fn drain(owner: &mut RemoteOwner, n: usize) -> Vec<u8> {
    let wire = &owner.wire;
    let mut data = Vec::new();
    for _ in 0..n {
        let Some(s) = owner.tx.front(&wire.tx) else {
            break;
        };
        let len = s.len();
        data.extend_from_slice(s);
        assert!(
            owner
                .tx
                .consume(&wire.tx, len, wire, wire.budget_blocked())
                .is_some()
        );
    }
    data
}
fn attachment(budget: &Arc<MemoryBudget>) -> (RemoteOwner, RemoteEndpoint) {
    let ((_, id), _) = connected(Instant::now());
    pair(
        id,
        budget,
        &RemoteChunkPool::new(budget, 1).unwrap(),
        Waker::noop().clone(),
        Arc::new(0.into()),
        None,
    )
    .unwrap()
}

#[tokio::test(start_paused = true)]
async fn full_ring_reads_first_response_and_eof_without_any_budget() {
    for payload in [&b"z"[..], &b""[..]] {
        let budget = MemoryBudget::new(1 << 20);
        let (mut owner, mut app) = attachment(&budget);
        let credit = budget.reserve(LOOKAHEAD_MEMORY).unwrap();
        for _ in 0..SLOTS {
            app.write_all(b"q").await.unwrap();
        }
        assert_eq!(owner.wire.tx.occupied.load(Ordering::Acquire), SLOTS);
        let busy = budget.reserve(budget.limit() - budget.used()).unwrap();
        let (rd, wr) = app.split_mut();
        let sink = wr.funded_download(credit);
        let initial = match &*owner.wire.lookahead.lock() {
            super::super::download::Lookahead::Available(c) => c.bytes.as_ptr() as usize,
            _ => unreachable!(),
        };
        let addr = "127.0.0.1:1234".parse().unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let pr = progress(calls.clone());
        let proxy = tokio::io::join(payload, tokio::io::sink());
        {
            let mut task = std::pin::pin!(relay::relay_remote_tcp(
                (rd, sink),
                proxy,
                (addr, addr),
                &pr,
                || 0
            ));
            assert!(futures::poll!(&mut task).is_pending());
            assert_eq!(
                calls.load(Ordering::Relaxed),
                usize::from(!payload.is_empty()),
                "full-ring first response was hidden by write credit"
            );
            if !payload.is_empty() {
                assert_eq!(drain(&mut owner, 1), b"q");
                assert!(futures::poll!(&mut task).is_pending());
                let head = owner.wire.tx.slots[0].take().unwrap();
                assert_eq!(
                    head.bytes.as_ptr() as usize,
                    initial,
                    "lookahead copied instead of transferred"
                );
                assert_eq!(&head.bytes[..head.len], payload);
                owner.wire.tx.slots[0].store(Some(head));
            }
            let err = tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .expect("full-ring EOF did not arm drain")
                .unwrap_err();
            assert!(err.is::<relay::DrainExpired>());
            assert_eq!(pr.download.load(Ordering::Relaxed), 0);
        }
        drop((app, owner, busy));
        assert_eq!(budget.used(), 0);
    }
}

#[tokio::test]
async fn download_chunks_keep_exact_extents_and_pending_flush() {
    for size in [0, 1, SMALL_CHUNK, BULK_CHUNK, 65535] {
        let budget = MemoryBudget::new(2 << 20);
        let (mut owner, mut app) = attachment(&budget);
        let credit = budget.reserve(LOOKAHEAD_MEMORY).unwrap();
        let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let mut src = &payload[..];
        let wake = Arc::new(Wakes::default());
        let waker: Waker = wake.clone().into();
        let mut cx = Context::from_waker(&waker);
        let (_, w) = app.split_mut();
        let mut sink = w.funded_download(credit);
        let mut sum = 0;
        loop {
            let Poll::Ready(Ok(n)) = sink.poll_read_from(&mut cx, &mut src) else {
                panic!("slice ready")
            };
            if n == 0 {
                break;
            }
            sum += n;
            assert_eq!(
                sink.poll_publish(&mut cx).map(Result::unwrap),
                Poll::Ready(n)
            );
        }
        if size > 0 {
            assert!(Pin::new(sink.writer()).poll_flush(&mut cx).is_pending());
            assert!(owner.wire.tx_flushing.load(Ordering::Acquire));
        }
        assert_eq!(sum, size);
        assert_eq!(drain(&mut owner, SLOTS), payload);
        assert!(Pin::new(sink.writer()).poll_flush(&mut cx).is_ready());
        drop(sink);
        drop((app, owner));
        assert_eq!(budget.used(), 0);
    }
}

#[tokio::test]
async fn remote_relay_heap_lifecycle() {
    if relay::remote_memory_tests::isolated() {
        return;
    }
    let budget = MemoryBudget::new(2 << 20);
    let (mut owner, mut app) = attachment(&budget);
    let credit = budget.reserve(LOOKAHEAD_MEMORY).unwrap();
    let mut src = vec![0x31; 3 * BULK_CHUNK];
    app.write_all(&src).await.unwrap();
    assert_eq!(drain(&mut owner, SLOTS), src);
    let (_, w) = app.split_mut();
    let sink = w.funded_download(credit);
    src.clear();
    relay::remote_memory_tests::warm_download(sink, |eof| {
        if !eof {
            assert!(
                owner.wire.tx_flushing.load(Ordering::Acquire),
                "pending proxy read did not arm the worker flush"
            );
        }
        let data = drain(&mut owner, SLOTS);
        if eof {
            assert!(owner.shutdown_pending());
            owner.finish_shutdown(Ok(()));
        }
        data
    })
    .await;
    drop((app, owner));
    assert_eq!(budget.used(), 0);
    println!(
        "P2_REMOTE_LOOKAHEAD_BYTES={} final_used={}",
        LOOKAHEAD_MEMORY,
        budget.used()
    );
}
