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
    if relay::remote_memory_tests::isolated("remote_relay_heap_lifecycle") {
        return;
    }
    let budget = MemoryBudget::new(2 << 20);
    let (mut owner, mut app) = attachment(&budget);
    let credit = budget.reserve(LOOKAHEAD_MEMORY).unwrap();
    let src = vec![0x31; 3 * BULK_CHUNK];
    app.write_all(&src).await.unwrap();
    assert_eq!(drain(&mut owner, SLOTS), src);
    let (_, w) = app.split_mut();
    let sink = w.funded_download(credit);
    relay::remote_memory_tests::warm_download(sink, &[0x5e; 24 << 10], |eof| {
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

struct ReadOffer<'a> {
    data: &'a [u8],
    capacity: usize,
}

impl AsyncRead for ReadOffer<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.capacity = buf.remaining();
        buf.put_slice(&self.data[..self.data.len().min(self.capacity)]);
        Poll::Ready(Ok(()))
    }
}

fn read_offer(sink: &mut impl DownloadSink, cx: &mut Context<'_>, input: &[u8]) -> (usize, usize) {
    let mut src = ReadOffer {
        data: input,
        capacity: 0,
    };
    let Poll::Ready(Ok(n)) = sink.poll_read_from(cx, &mut src) else {
        panic!("source should be readable")
    };
    (src.capacity, n)
}

fn publish(sink: &mut impl DownloadSink, cx: &mut Context<'_>, n: usize) {
    assert_eq!(sink.poll_publish(cx).map(Result::unwrap), Poll::Ready(n));
}

fn check_offers(rows: &[(usize, usize)]) {
    let budget = MemoryBudget::new(8 << 20);
    let (mut owner, mut app) = attachment(&budget);
    let mut sink = app
        .split_mut()
        .1
        .funded_download(budget.reserve(LOOKAHEAD_MEMORY).unwrap());
    let mut cx = Context::from_waker(Waker::noop());
    for &(record, expected) in rows {
        let payload: Vec<_> = (0..record).map(|i| (i % 251) as u8).collect();
        let (offered, n) = read_offer(&mut sink, &mut cx, &payload);
        assert_eq!(offered, expected, "wrong upstream read offer");
        assert_eq!(n, expected.min(record));
        publish(&mut sink, &mut cx, n);
        assert_eq!(drain(&mut owner, 1), payload[..n]);
    }
    drop(sink);
    drop((app, owner));
    assert_eq!(budget.used(), 0);
}

#[test]
fn bulk_promotion_keeps_large_reads_after_short_records() {
    check_offers(&[
        (SMALL_CHUNK, SMALL_CHUNK),
        (BULK_CHUNK, BULK_CHUNK),
        (1, BULK_CHUNK),
        (BULK_CHUNK, BULK_CHUNK),
        (BULK_CHUNK, BULK_CHUNK),
        (BULK_CHUNK, BULK_CHUNK),
        (BULK_CHUNK + 1, LARGE_CHUNK),
        (1, LARGE_CHUNK),
        (3, LARGE_CHUNK),
        (LARGE_CHUNK, LARGE_CHUNK),
    ]);
}

fn record(
    sink: &mut impl DownloadSink,
    owner: &mut RemoteOwner,
    cx: &mut Context<'_>,
    offer: usize,
    record_len: usize,
) {
    let data = &BLOCK[..record_len];
    let (offered, n) = read_offer(sink, cx, data);
    assert_eq!((offered, n), (offer, record_len.min(offer)));
    publish(sink, cx, n);
    assert_eq!(drain(owner, 1), data[..n]);
}

#[tokio::test]
async fn tls_records_exhaust_six_probes_then_keep_funded_bulk_reads() {
    if relay::remote_memory_tests::isolated(
        "tls_records_exhaust_six_probes_then_keep_funded_bulk_reads",
    ) {
        return;
    }
    let budget = MemoryBudget::new(8 << 20);
    let (mut owner, mut app) = attachment(&budget);
    let mut sink = app
        .split_mut()
        .1
        .funded_download(budget.reserve(LOOKAHEAD_MEMORY).unwrap());
    let mut cx = Context::from_waker(Waker::noop());
    record(&mut sink, &mut owner, &mut cx, SMALL_CHUNK, BULK_CHUNK);
    for threshold in [4, 32, 128] {
        for _ in 0..threshold {
            record(&mut sink, &mut owner, &mut cx, BULK_CHUNK, BULK_CHUNK);
        }
        for _ in 0..2 {
            record(&mut sink, &mut owner, &mut cx, LARGE_CHUNK, BULK_CHUNK);
        }
    }
    for _ in 0..=128 {
        record(&mut sink, &mut owner, &mut cx, BULK_CHUNK, BULK_CHUNK);
    }
    warm_tier(sink, &mut owner, BULK_CHUNK).await;
    drop((owner, app));
    assert_eq!(budget.used(), 0);
}

#[tokio::test]
async fn slow_start_recovers_on_the_second_large_probe_round() {
    if relay::remote_memory_tests::isolated("slow_start_recovers_on_the_second_large_probe_round") {
        return;
    }
    let budget = MemoryBudget::new(8 << 20);
    let (mut owner, mut app) = attachment(&budget);
    let mut sink = app
        .split_mut()
        .1
        .funded_download(budget.reserve(LOOKAHEAD_MEMORY).unwrap());
    let mut cx = Context::from_waker(Waker::noop());
    prime(&mut sink, &mut owner, &mut cx, 0);
    for n in [BULK_CHUNK / 2, BULK_CHUNK] {
        record(&mut sink, &mut owner, &mut cx, LARGE_CHUNK, n);
    }
    for _ in 0..16 {
        record(&mut sink, &mut owner, &mut cx, BULK_CHUNK, BULK_CHUNK);
    }
    record(&mut sink, &mut owner, &mut cx, BULK_CHUNK, BULK_CHUNK - 1);
    owner.wire.pool.drain();
    let busy = budget.reserve(budget.limit() - budget.used()).unwrap();
    assert_eq!(
        read_offer(&mut sink, &mut cx, BLOCK),
        (SMALL_CHUNK, SMALL_CHUNK)
    );
    assert!(owner.wire.needs_lookahead.load(Ordering::Acquire));
    publish(&mut sink, &mut cx, SMALL_CHUNK);
    assert_eq!(drain(&mut owner, 1), BLOCK[..SMALL_CHUNK]);
    drop(busy);
    for _ in 0..16 {
        record(&mut sink, &mut owner, &mut cx, BULK_CHUNK, BULK_CHUNK);
    }
    let (offered, n) = read_offer(&mut sink, &mut cx, BLOCK);
    assert_eq!(
        (offered, n),
        (LARGE_CHUNK, LARGE_CHUNK),
        "second probe missing after 32 full reads"
    );
    publish(&mut sink, &mut cx, n);
    assert_eq!(drain(&mut owner, 1), BLOCK);
    for n in [1, 2, BULK_CHUNK] {
        record(&mut sink, &mut owner, &mut cx, LARGE_CHUNK, n);
    }
    warm_tier(sink, &mut owner, LARGE_CHUNK).await;
    drop((owner, app));
    assert_eq!(budget.used(), 0);
}

#[test]
fn short_rpc_keeps_small_grants() {
    check_offers(&[
        (3, SMALL_CHUNK),
        (SMALL_CHUNK - 1, SMALL_CHUNK),
        (19, SMALL_CHUNK),
    ]);
}

const BLOCK: &[u8] = &[0x6a; LARGE_CHUNK];

fn prime(
    sink: &mut impl DownloadSink,
    owner: &mut RemoteOwner,
    cx: &mut Context<'_>,
    large: usize,
) {
    for size in std::iter::once(SMALL_CHUNK)
        .chain([BULK_CHUNK; 4])
        .chain(std::iter::repeat_n(LARGE_CHUNK, large))
    {
        let (offer, n) = read_offer(sink, cx, BLOCK);
        assert_eq!((offer, n), (size, size));
        publish(sink, cx, n);
    }
    drain(owner, SLOTS);
}

#[test]
fn budget_fallback_does_not_count_as_a_large_probe() {
    let budget = MemoryBudget::new(2 << 20);
    let (mut owner, mut app) = attachment(&budget);
    let mut sink = app
        .split_mut()
        .1
        .funded_download(budget.reserve(LOOKAHEAD_MEMORY).unwrap());
    let mut cx = Context::from_waker(Waker::noop());
    prime(&mut sink, &mut owner, &mut cx, 0);
    for (room, expected) in [
        (BULK_CHUNK, BULK_CHUNK),
        (SMALL_CHUNK, SMALL_CHUNK),
        (0, SMALL_CHUNK),
    ] {
        owner.wire.pool.drain();
        let spare = if room == 0 {
            0
        } else {
            room + size_of::<Chunk>()
        };
        let busy = budget
            .reserve(budget.limit() - budget.used() - spare)
            .unwrap();
        assert_eq!(read_offer(&mut sink, &mut cx, BLOCK), (expected, expected));
        publish(&mut sink, &mut cx, expected);
        if room == 0 {
            assert!(owner.wire.needs_lookahead.load(Ordering::Acquire));
        }
        assert_eq!(drain(&mut owner, 1), BLOCK[..expected]);
        drop(busy);
    }
    assert_eq!(
        read_offer(&mut sink, &mut cx, BLOCK),
        (LARGE_CHUNK, LARGE_CHUNK)
    );
    drop(sink);
    drop((app, owner));
    assert_eq!(budget.used(), 0);
}

#[tokio::test(start_paused = true)]
async fn large_ring_waits_for_low_water_but_not_for_eof_or_refill() {
    for case in ["publish", "eof", "refill"] {
        let budget = MemoryBudget::new(8 << 20);
        let now = Instant::now();
        let ((mut stack, id), _) = connected(now);
        let (mut owner, mut app) = pair(
            id,
            &budget,
            &RemoteChunkPool::new(&budget, 1).unwrap(),
            Waker::noop().clone(),
            Arc::default(),
            None,
        )
        .unwrap();
        let (rd, w) = app.split_mut();
        let mut sink = w.funded_download(budget.reserve(LOOKAHEAD_MEMORY).unwrap());
        let wakes = Arc::new(Wakes::default());
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        prime(&mut sink, &mut owner, &mut cx, 1);
        for _ in 0..(LARGE_SLOTS - usize::from(case == "refill")) {
            assert_eq!(
                read_offer(&mut sink, &mut cx, BLOCK),
                (LARGE_CHUNK, LARGE_CHUNK)
            );
            publish(&mut sink, &mut cx, LARGE_CHUNK);
        }
        owner.wire.pool.drain();
        let busy = budget.reserve(budget.limit() - budget.used()).unwrap();
        if case == "eof" {
            let addr = ([127, 0, 0, 1], 443).into();
            let pr = progress(Arc::default());
            let relay = relay::relay_remote_tcp(
                (rd, sink),
                tokio::io::join(&b""[..], tokio::io::sink()),
                (addr, addr),
                &pr,
                || 0,
            );
            let error = tokio::time::timeout(Duration::from_secs(2), relay)
                .await
                .expect("full-ring EOF must arm drain")
                .unwrap_err();
            assert!(error.is::<relay::DrainExpired>());
        } else {
            assert_eq!(read_offer(&mut sink, &mut cx, b"x"), (SMALL_CHUNK, 1));
            if case == "refill" {
                publish(&mut sink, &mut cx, 1);
                assert!(sink.poll_read_from(&mut cx, &mut &b"y"[..]).is_pending());
            } else {
                assert!(sink.poll_publish(&mut cx).is_pending());
            }
            assert_eq!(owner.wire.tx.occupied.load(Ordering::Acquire), LARGE_SLOTS);
            for left in (WAKE_LOW_WATERMARK..LARGE_SLOTS).rev() {
                // Only the last accepted byte returns a slot. Isolate that edge from TCP cwnd growth.
                assert_eq!(owner.tx.front(&owner.wire.tx).unwrap(), BLOCK);
                assert!(
                    owner
                        .tx
                        .consume(&owner.wire.tx, LARGE_CHUNK - 1, &owner.wire, false)
                        .is_none()
                );
                assert_eq!(owner.pump_tx(&mut stack, 1, now).unwrap(), 1);
                assert_eq!(owner.wire.tx.occupied.load(Ordering::Acquire), left);
                let ready = case == "refill" || left == WAKE_LOW_WATERMARK;
                assert_eq!(
                    wakes.0.load(Ordering::Relaxed),
                    usize::from(ready),
                    "incorrect slot wake at {left}"
                );
                if case == "refill" {
                    assert_eq!(read_offer(&mut sink, &mut cx, b"y").1, 1);
                    break;
                }
            }
            publish(&mut sink, &mut cx, 1);
            drop(sink);
        }
        drop((app, owner, busy));
        assert_eq!(budget.used(), 0);
    }
}

#[tokio::test]
async fn large_relay_heap_lifecycle() {
    if relay::remote_memory_tests::isolated("large_relay_heap_lifecycle") {
        return;
    }
    let budget = MemoryBudget::new(8 << 20);
    let (mut owner, mut app) = attachment(&budget);
    let mut sink = app
        .split_mut()
        .1
        .funded_download(budget.reserve(LOOKAHEAD_MEMORY).unwrap());
    prime(
        &mut sink,
        &mut owner,
        &mut Context::from_waker(Waker::noop()),
        1,
    );
    warm_tier(sink, &mut owner, LARGE_CHUNK).await;
    drop((owner, app));
    assert_eq!(budget.used(), 0);
}

async fn warm_tier(
    mut sink: impl DownloadSink + Send + Unpin,
    owner: &mut RemoteOwner,
    size: usize,
) {
    owner.wire.pool.drain();
    let baseline = owner.wire.budget.used();
    let mut cx = Context::from_waker(Waker::noop());
    // Three live payloads plus the next pending read, all funded at the selected width.
    for _ in 0..4 {
        assert_eq!(read_offer(&mut sink, &mut cx, BLOCK), (size, size));
        publish(&mut sink, &mut cx, size);
    }
    assert_eq!(
        owner.wire.budget.used() - baseline,
        4 * (size + size_of::<Chunk>())
    );
    assert_eq!(drain(owner, SLOTS), BLOCK[..size].repeat(4));
    let payload = vec![0x47; 3 * size];
    relay::remote_memory_tests::warm_download(sink, &payload, |eof| {
        let data = drain(owner, SLOTS);
        if eof {
            assert!(owner.shutdown_pending());
            owner.finish_shutdown(Ok(()));
        }
        data
    })
    .await;
}
