use super::*;
use crate::observe::meter::{DirWindow, RATE_HISTORY, RateHistory};
use crate::relay::RelayProgress;
use crate::stats::OutboundTracker;
use futures::task::AtomicWaker;
use honk_outbound::proxy::{PressureMailbox, SteadyTcp};
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::oneshot;

pub(crate) enum DirectOutcome {
    TunEof(RelayStats),
    Finished(anyhow::Result<RelayStats>),
    Cancelled,
    Fallback(TcpStream),
    FallbackProxy(Box<Prepared>),
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct DirectSnapshot {
    pub(crate) attached: bool,
    pub(crate) upload: u64,
    pub(crate) download: u64,
    pub(crate) first_upload: Option<Instant>,
    pub(crate) first_response: Option<Instant>,
    pub(crate) first_after_upload: Option<Instant>,
    pub(crate) last_download: Option<Instant>,
    pub(in crate::control) rates: [(u64, Option<Instant>, usize, u64); RATE_HISTORY],
}

#[derive(Default)]
pub(super) struct Totals {
    pub(super) upload: u64,
    pub(super) download: u64,
    first_upload: Option<Instant>,
    first_response: Option<Instant>,
    pub(super) last_download: Option<Instant>,
}

struct LiveDirect {
    window: [DirWindow; 2],
    first_after_upload: Option<Instant>,
}

#[derive(Default)]
struct DirectRates {
    first_after_upload: AtomicU64,
    completed: RateHistory<4>,
}

enum Reader {
    Quiet,
    Live(AtomicWaker),
    Proxy(Box<ProxyReader>),
}

impl Reader {
    fn waker(&self) -> Option<&AtomicWaker> {
        match self {
            Self::Quiet => None,
            Self::Live(waker) => Some(waker),
            Self::Proxy(reader) => Some(&reader.waker),
        }
    }
}

struct ProxyReader {
    waker: AtomicWaker,
    mailbox: PressureMailbox,
    ceiling: std::sync::OnceLock<(MemoryReservation, Arc<TcpCap>)>,
    _credit: honk_quota::MemoryCharge,
}

// The worker is the sole writer. The observation parent can sleep through any number
// of updates, including a greeting, upload and reply, without losing their times.
pub(super) struct SharedProgress {
    origin: Instant,
    counters: [Arc<AtomicU64>; 2],
    outbound: Option<Arc<OutboundTracker>>,
    revision: AtomicU64,
    upload: AtomicU64,
    download: AtomicU64,
    first_upload: AtomicU64,
    first_response: AtomicU64,
    rates: Option<Box<DirectRates>>,
    last_download: AtomicU64,
    reader: Reader,
    _credit: MemoryReservation,
}

impl SharedProgress {
    fn time(&self, encoded: u64) -> Option<Instant> {
        encoded
            .checked_sub(1)
            .map(|ns| self.origin + Duration::from_nanos(ns))
    }

    fn publish(
        &self,
        snapshot: &Totals,
        live: Option<&LiveDirect>,
        sample: Option<(Instant, usize, u64)>,
    ) {
        let encode = |time: Option<Instant>| {
            time.map_or(0, |at| {
                u64::try_from(at.saturating_duration_since(self.origin).as_nanos())
                    .unwrap_or(u64::MAX)
                    .saturating_add(1)
            })
        };
        // A reader seeing any new field must also see the odd revision on recheck.
        self.revision.fetch_add(1, Ordering::Relaxed);
        std::sync::atomic::fence(Ordering::Release);
        self.upload.store(snapshot.upload, Ordering::Relaxed);
        self.download.store(snapshot.download, Ordering::Relaxed);
        self.first_upload
            .store(encode(snapshot.first_upload), Ordering::Relaxed);
        self.first_response
            .store(encode(snapshot.first_response), Ordering::Relaxed);
        if let Some(rates) = &self.rates {
            rates
                .first_after_upload
                .store(encode(live.unwrap().first_after_upload), Ordering::Relaxed);
            if let Some((at, dir, rate)) = sample {
                rates.completed.push([
                    snapshot.upload + snapshot.download,
                    encode(Some(at)),
                    dir as u64,
                    rate,
                ]);
            }
        }
        self.last_download
            .store(encode(snapshot.last_download), Ordering::Relaxed);
        self.revision.fetch_add(1, Ordering::Release);
    }

    fn snapshot(&self) -> (u64, DirectSnapshot) {
        loop {
            let rev = self.revision.load(Ordering::Acquire);
            if rev & 1 != 0 {
                std::hint::spin_loop();
                continue;
            }
            let snapshot = DirectSnapshot {
                attached: rev != 0,
                upload: self.upload.load(Ordering::Relaxed),
                download: self.download.load(Ordering::Relaxed),
                first_upload: self.time(self.first_upload.load(Ordering::Relaxed)),
                first_response: self.time(self.first_response.load(Ordering::Relaxed)),
                first_after_upload: self
                    .rates
                    .as_ref()
                    .and_then(|r| self.time(r.first_after_upload.load(Ordering::Relaxed))),
                rates: self
                    .rates
                    .as_ref()
                    .map(|r| {
                        r.completed
                            .snapshot()
                            .map(|[end, at, dir, rate]| (end, self.time(at), dir as usize, rate))
                    })
                    .unwrap_or_default(),
                last_download: self.time(self.last_download.load(Ordering::Relaxed)),
            };
            std::sync::atomic::fence(Ordering::Acquire);
            if self.revision.load(Ordering::Relaxed) == rev {
                return (rev, snapshot);
            }
        }
    }
}

pub(crate) struct DirectObserver {
    shared: Arc<SharedProgress>,
    terminal: Option<oneshot::Receiver<DirectOutcome>>,
    seen: u64,
}

impl DirectObserver {
    pub(crate) fn received_reply(&self) -> bool {
        self.shared.counters[1].load(Ordering::Relaxed) != 0
    }

    pub(crate) fn copy_progress(&self) -> RelayProgress {
        let [upload, download] = &self.shared.counters;
        RelayProgress {
            upload: Arc::clone(upload),
            download: Arc::clone(download),
            outbound: self.shared.outbound.clone(),
            first_response: None,
            on_transfer: None,
        }
    }

    pub(crate) fn poll_update(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<(DirectSnapshot, Option<DirectOutcome>)> {
        let Some(receiver) = &mut self.terminal else {
            return Poll::Pending;
        };
        if let Some(reader) = self.shared.reader.waker() {
            reader.register(cx.waker());
        }
        let terminal = match std::pin::Pin::new(receiver).poll(cx) {
            Poll::Ready(Ok(outcome)) => Some(outcome),
            Poll::Ready(Err(_)) => Some(DirectOutcome::Finished(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "Direct owner exited before completion",
            )
            .into()))),
            Poll::Pending => None,
        };
        // Poll the terminal first: its release orders even a final, unpublished sample.
        if let Reader::Proxy(reader) = &self.shared.reader {
            reader.mailbox.dispatch();
        }
        if terminal.is_some() {
            self.terminal = None;
        } else if self.shared.revision.load(Ordering::Acquire) == self.seen {
            return Poll::Pending;
        }
        let (rev, snapshot) = self.shared.snapshot();
        self.seen = rev;
        Poll::Ready((snapshot, terminal))
    }
}

pub(crate) struct Prepared {
    pub(crate) socket: TcpStream,
    pub(crate) codec: Box<SteadyTcp>,
    shared: Arc<SharedProgress>,
}

pub(super) struct TcpCap {
    pub(super) limit: Arc<honk_quota::MemoryBudget>,
    _meta: MemoryReservation,
}

// Each step returns both regions, even if the socket or the Stack blocks.
pub(super) struct WorkerScratch {
    pub(super) rx: Box<[u8]>,
    pub(super) tx: Vec<u8>,
    pub(super) users: usize,
    _credit: honk_quota::MemoryCharge,
}

impl WorkerScratch {
    pub(super) const RX: usize = 64 << 10;
    const TX: usize = 72 << 10;
}

impl TcpCap {
    pub(crate) const META: usize =
        size_of::<Self>() + size_of::<honk_quota::MemoryBudget>() + 4 * size_of::<usize>();
}
impl Prepared {
    // Root already paid for transit. Commit the queue ceiling and any
    // overflow credit only after ADD, leaving no state behind on refusal.
    pub(super) fn register(
        &mut self,
        owner: &mut std::sync::Weak<TcpCap>,
        scratch: &mut Option<Box<WorkerScratch>>,
        epoll: &SharedEpoll,
        token: u64,
    ) -> io::Result<()> {
        use honk_quota::{MemoryBudget, reserve_with_cap};
        let Reader::Proxy(reader) = &self.shared.reader else {
            unreachable!()
        };
        let root = reader._credit.budgets()[1].as_ref().unwrap();
        let full = io::ErrorKind::OutOfMemory;
        let cap = match owner.upgrade() {
            Some(c) => c,
            None => Arc::new(TcpCap {
                _meta: root.reserve(TcpCap::META).ok_or(full)?,
                limit: MemoryBudget::new((root.limit() / 4).min(6 << 20)),
            }),
        };
        let credit = cap.limit.reserve(reader._credit.bytes()).ok_or(full)?;
        let pay = |n| reserve_with_cap(root, Some(&cap.limit), n).ok_or(full);
        let mut first = None;
        let flow = if let Some(ss) = self.codec.ss() {
            if scratch.is_none() {
                let charge =
                    pay(size_of::<WorkerScratch>() + WorkerScratch::RX + WorkerScratch::TX)?;
                first = Some(Box::new(WorkerScratch {
                    rx: vec![0; WorkerScratch::RX].into_boxed_slice(),
                    tx: Vec::with_capacity(WorkerScratch::TX),
                    users: 0,
                    _credit: charge,
                }));
            }
            Some((pay(ss.buffered())?, ss))
        } else {
            None
        };
        epoll
            .fd
            .add(self.socket.as_raw_fd(), READ_INTEREST, token)?;
        if let Some((charge, ss)) = flow {
            scratch.get_or_insert_with(|| first.unwrap()).users += 1;
            ss.claim(charge);
        }
        *owner = Arc::downgrade(&cap);
        assert!(reader.ceiling.set((credit, cap)).is_ok());
        Ok(())
    }
}

pub(super) enum Pending {
    Raw(TcpStream, Arc<SharedProgress>),
    Proxy(Box<Prepared>),
}

impl std::ops::Deref for Pending {
    type Target = TcpStream;
    fn deref(&self) -> &TcpStream {
        match self {
            Self::Raw(socket, _) => socket,
            Self::Proxy(proxy) => &proxy.socket,
        }
    }
}

pub(crate) struct DirectAttach {
    pub(super) socket: Pending,
    terminal: oneshot::Sender<DirectOutcome>,
}

pub(super) struct Progress {
    // The observer may have exited; the writer must drop before the last credit owner.
    pub(super) proxy: Option<Box<SteadyTcp>>,
    live: Option<Box<LiveDirect>>,
    shared: Arc<SharedProgress>,
    terminal: oneshot::Sender<DirectOutcome>,
    pub(super) snapshot: Totals,
}

impl DirectAttach {
    #[cfg(test)]
    pub(crate) const CAP_BYTES: usize = TcpCap::META;
    pub(crate) fn required_bytes(observe_live: bool) -> usize {
        // The two Arc headers and the channel's shared state include both wakers.
        let base = size_of::<SharedProgress>()
            + size_of::<Self>()
            + size_of::<DirectObserver>()
            + size_of::<DirectOutcome>()
            + 256;
        if observe_live {
            base + size_of::<LiveDirect>() + size_of::<DirectRates>()
        } else {
            base
        }
    }

    #[cfg(test)]
    pub(crate) fn credit(
        reserve: impl FnOnce(usize) -> Option<MemoryReservation>,
    ) -> Option<MemoryReservation> {
        reserve(Self::required_bytes(true))
    }

    pub(crate) fn new(
        socket: TcpStream,
        progress: &RelayProgress,
        credit: MemoryReservation,
        observe_live: bool,
    ) -> (Self, DirectObserver) {
        let reader = if observe_live {
            Reader::Live(AtomicWaker::new())
        } else {
            Reader::Quiet
        };
        Self::prepare(socket, progress, credit, observe_live, reader, Pending::Raw)
    }

    fn prepare(
        socket: TcpStream,
        progress: &RelayProgress,
        mut credit: MemoryReservation,
        observe_live: bool,
        reader: Reader,
        wrap: impl FnOnce(TcpStream, Arc<SharedProgress>) -> Pending,
    ) -> (Self, DirectObserver) {
        let bytes = Self::required_bytes(observe_live);
        assert!(credit.bytes() >= bytes);
        credit.shrink_to(bytes);
        let origin = Instant::now();
        let shared = Arc::new(SharedProgress {
            origin,
            revision: 0.into(),
            upload: 0.into(),
            download: 0.into(),
            counters: [Arc::clone(&progress.upload), Arc::clone(&progress.download)],
            outbound: progress.outbound.clone(),
            first_upload: 0.into(),
            first_response: 0.into(),
            rates: observe_live.then(Box::default),
            last_download: 0.into(),
            reader,
            _credit: credit,
        });
        let (terminal, receiver) = oneshot::channel();
        let observer = DirectObserver {
            shared: Arc::clone(&shared),
            terminal: Some(receiver),
            seen: 0,
        };
        (
            Self {
                socket: wrap(socket, shared),
                terminal,
            },
            observer,
        )
    }

    pub(crate) fn proxy_bytes() -> usize {
        size_of::<Prepared>() + size_of::<SteadyTcp>() + size_of::<ProxyReader>()
    }

    pub(crate) fn proxy(
        socket: TcpStream,
        codec: Box<SteadyTcp>,
        progress: &RelayProgress,
        credit: MemoryReservation,
        live: bool,
        extra: honk_quota::MemoryCharge,
    ) -> (Self, DirectObserver) {
        let reader = Reader::Proxy(Box::new(ProxyReader {
            waker: AtomicWaker::new(),
            mailbox: codec.mailbox(),
            ceiling: Default::default(),
            _credit: extra,
        }));
        Self::prepare(socket, progress, credit, live, reader, |socket, shared| {
            Pending::Proxy(Box::new(Prepared {
                socket,
                codec,
                shared,
            }))
        })
    }

    pub(crate) fn cancelled(&self) -> bool {
        self.terminal.is_closed()
    }

    pub(crate) fn reject(self) {
        let _ = self.terminal.send(match self.socket {
            Pending::Raw(socket, _) => DirectOutcome::Fallback(socket),
            Pending::Proxy(payload) => DirectOutcome::FallbackProxy(payload),
        });
    }

    pub(crate) fn cancel(self) {
        drop(self.socket);
        let _ = self.terminal.send(DirectOutcome::Cancelled);
    }

    pub(super) fn accepted(self) -> (TcpStream, Progress, Option<std::task::Waker>) {
        let mut proxy = None;
        let (socket, shared) = match self.socket {
            Pending::Raw(socket, shared) => (socket, shared),
            Pending::Proxy(payload) => {
                proxy = Some(payload.codec);
                (payload.socket, payload.shared)
            }
        };
        let observe_live = shared.rates.is_some();
        let progress = Progress {
            proxy,
            live: observe_live.then(|| {
                Box::new(LiveDirect {
                    window: [DirWindow::seed(0, shared.origin); 2],
                    first_after_upload: None,
                })
            }),
            shared,
            terminal: self.terminal,
            snapshot: Totals::default(),
        };
        // All counters and timestamps are still at their initial values.
        progress.shared.revision.store(2, Ordering::Release);
        let wake = progress
            .shared
            .reader
            .waker()
            .filter(|_| observe_live)
            .and_then(AtomicWaker::take);
        (socket, progress, wake)
    }
}

impl Progress {
    pub(super) fn live(&self) -> bool {
        self.live.is_some()
    }

    pub(super) fn pressure(&mut self, socket: &TcpStream, now: Instant) -> bool {
        let Reader::Proxy(reader) = &self.shared.reader else {
            return false;
        };
        let codec = self.proxy.as_mut().unwrap();
        #[cfg(test)]
        super::tests::PRESSURE_CALLS.update(|n| n + 1);
        codec.observe(
            socket,
            &reader.mailbox,
            self.snapshot.first_response.is_some() || codec.authenticated(),
            now,
        )
    }

    pub(super) fn add(
        &mut self,
        upload: bool,
        n: usize,
        now: Instant,
        arrival: Option<(Instant, bool)>,
    ) -> bool {
        let (at, after_upload) = arrival.unwrap_or((now, self.snapshot.upload != 0));
        let mut rate_ready = false;
        if upload {
            self.snapshot.upload += n as u64;
            self.snapshot.first_upload.get_or_insert(now);
        } else {
            self.snapshot.download += n as u64;
            self.snapshot.first_response.get_or_insert(at);
            self.snapshot.last_download = Some(now);
        }
        if let Some(live) = &mut self.live {
            if !upload && after_upload {
                live.first_after_upload.get_or_insert(at);
            }
            let dir = usize::from(!upload);
            if let Some(rate) = live.window[dir].record(n as u64, now) {
                self.shared
                    .publish(&self.snapshot, Some(live), Some((now, dir, rate)));
                // Return the waker through DirectStep, outside the owner lock.
                rate_ready = true;
            }
        }
        self.shared.counters[usize::from(!upload)].fetch_add(n as u64, Ordering::Relaxed);
        if let Some(outbound) = &self.shared.outbound {
            let counter = if upload {
                &outbound.tx_bytes
            } else {
                &outbound.rx_bytes
            };
            counter.fetch_add(n as u64, Ordering::Relaxed);
        }
        rate_ready
    }

    pub(super) fn publish(&self) -> Option<std::task::Waker> {
        self.shared
            .publish(&self.snapshot, self.live.as_deref(), None);
        self.shared.reader.waker().and_then(AtomicWaker::take)
    }

    pub(super) fn finish(self, outcome: DirectOutcome) {
        self.shared
            .publish(&self.snapshot, self.live.as_deref(), None);
        let _ = self.terminal.send(outcome);
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::attach_with_live_observation;
    use super::*;
    use honk_quota::MemoryBudget;
    use std::task::{Wake, Waker};

    #[cfg(target_os = "linux")]
    impl DirectObserver {
        pub(in crate::control) fn register_reader(&self, waker: &Waker) {
            self.shared.reader.waker().unwrap().register(waker);
        }
    }

    #[derive(Default)]
    struct WakeCount(AtomicU64);

    impl Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    thread_local! {
        static CREDIT: std::cell::Cell<Option<std::sync::Weak<SharedProgress>>> = const { std::cell::Cell::new(None) };
    }

    impl Drop for LiveDirect {
        fn drop(&mut self) {
            if let Some(credit) = CREDIT.take() {
                assert!(
                    credit.strong_count() > 0,
                    "Direct writer outlived its credit"
                );
            }
        }
    }

    #[test]
    fn shared_progress_zero_nonlive_overhead() {
        assert_eq!(size_of::<SharedProgress>(), 144);
        assert_eq!(DirectAttach::required_bytes(false), 496);
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        assert_eq!((size_of::<Slot>(), size_of::<DirectReactor>()), (248, 368));
        println!(
            "SharedProgress={} required_bytes(false)={} required_bytes(true)={}",
            size_of::<SharedProgress>(),
            DirectAttach::required_bytes(false),
            DirectAttach::required_bytes(true)
        );
    }

    #[test]
    fn duplex_refutes_slow_any_order() {
        use crate::control::netstack::RemoteProgress;
        use crate::observe::meter::tests::{admitted, score_pair};
        use honk_outbound::group::ScoreOutcome;
        for direct in [false, true] {
            for grouped in [false, true] {
                for fast_first in [false, true] {
                    let (gm, [a, _], ctx) = score_pair();
                    let flows = [(); 2].map(|_| admitted(&gm, a, &ctx));
                    let budget = MemoryBudget::new(1 << 16);
                    let t = Instant::now();
                    for meter in &flows {
                        let (attach, mut observer, _, _) =
                            attach_with_live_observation(&budget, true);
                        let (_, mut progress, _) = attach.accepted();
                        let mut previous = (0, 0);
                        let mut cx = Context::from_waker(Waker::noop());
                        let mut remote = RemoteProgress::live_download();
                        let mut events = Vec::new();
                        for i in 0..=10 {
                            events.push((i * 100 + if fast_first { 500 } else { 0 }, true, 8192));
                            events.push((i * 100 + if fast_first { 0 } else { 500 }, false, 65536));
                        }
                        events.extend([(2001, false, 1), (2005, false, 1)]);
                        events.sort_unstable();
                        for (ms, tx, n) in events {
                            let now = t + Duration::from_millis(ms);
                            let publish = !grouped || ms == 2005;
                            if !direct {
                                if tx {
                                    meter.transfer_at(n as u64, 0, now);
                                } else {
                                    remote(n, now, publish, meter);
                                }
                            } else {
                                progress.add(tx, n, now, None);
                                progress.publish();
                                if publish {
                                    let Poll::Ready((next, None)) = observer.poll_update(&mut cx)
                                    else {
                                        panic!("no Direct update")
                                    };
                                    next.observe(previous, meter);
                                    previous = (next.upload, next.download);
                                }
                            }
                        }
                    }
                    for meter in flows {
                        meter.finish(ScoreOutcome::Success);
                    }
                    // A grace check must not resurrect a refuted vote, even after close.
                    let later = t + Duration::from_secs(4);
                    gm.score_route_for_group("test", a, ctx.clone())
                        .unwrap()
                        .admit(later)
                        .unwrap()
                        .finish(ScoreOutcome::Shutdown, false, false, later);
                    let view = gm.score_runtime_telemetry("test", later);
                    assert_eq!(
                        view.member(a).1.unwrap().sustained_bps,
                        [Some(11 * 8192 * 8), Some(11 * 65536 * 8)]
                    );
                    assert_eq!(
                        gm.score_reason_snapshot()[0].tcp.ordinary_switch,
                        0,
                        "direct={direct} grouped={grouped} fast_first={fast_first}"
                    );
                    assert_eq!(
                        gm.selection_plan_for_target("test", &ctx).entries[0]
                            .node
                            .id,
                        a
                    );
                }
            }
        }
    }

    #[test]
    fn b_direct_duplex() {
        use crate::observe::meter::tests::{admitted, score_pair};
        use honk_outbound::group::{ScoreSwitchReason, ScoreTarget};
        assert!(size_of::<super::super::Slot>() <= 264);
        let budget = MemoryBudget::new(64 << 10);
        let (attach, observer, _, _) = attach_with_live_observation(&budget, false);
        let (_, quiet, _) = attach.accepted();
        assert!(quiet.live.is_none() && quiet.shared.rates.is_none());
        let base = budget.used();
        drop((quiet, observer));
        for (before, after) in [(4096, 1), (1, 4096)] {
            for grouped in [false, true] {
                let (gm, [a, b], mut ctx) = score_pair();
                ctx.target_family = Some(honk_outbound::alive::IpVersion::V4);
                ctx.target = Some(ScoreTarget::domain("demo.example", 443));
                let flows = [(); 2].map(|_| admitted(&gm, a, &ctx));
                for meter in &flows {
                    let (attach, mut observer, _, _) = attach_with_live_observation(&budget, true);
                    let (_, mut progress, _) = attach.accepted();
                    assert_eq!(
                        budget.used(),
                        base + size_of::<LiveDirect>() + size_of::<DirectRates>()
                    );
                    let mut previous = DirectSnapshot::default();
                    let mut cx = Context::from_waker(Waker::noop());
                    let t = Instant::now();
                    for (up, bytes, ms) in (0..10).map(|i| (true, 8192, i * 100)).chain([
                        (false, before, 990),
                        (true, 8192, 1000),
                        (false, after, 1010),
                    ]) {
                        progress.add(up, bytes, t + Duration::from_millis(ms), None);
                        progress.publish();
                        if grouped && (990..1010).contains(&ms) {
                            continue;
                        }
                        let Poll::Ready((update, None)) = observer.poll_update(&mut cx) else {
                            panic!("no Direct update")
                        };
                        update.observe((previous.upload, previous.download), meter);
                        previous = update;
                    }
                    assert_eq!((previous.upload, previous.download), (90112, 4097));
                    meter.finish(honk_outbound::group::ScoreOutcome::Success);
                    drop(observer);
                    CREDIT.set(Some(Arc::downgrade(&progress.shared)));
                    drop(progress);
                    assert!(CREDIT.take().is_none());
                    assert_eq!(budget.used(), 0);
                }
                let view =
                    gm.score_runtime_telemetry("test", Instant::now() + Duration::from_secs(2));
                assert_eq!(
                    view.last_switch.unwrap().reason,
                    ScoreSwitchReason::SlowEscape
                );
                assert_eq!(
                    view.member(a).1.unwrap().sustained_bps,
                    [Some(720896), None]
                );
                assert_eq!(
                    gm.selection_plan_for_target("test", &ctx).entries[0]
                        .node
                        .id,
                    b
                );
            }
        }
    }

    #[test]
    fn worker_direct_keeps_first_post_upload_reply_across_grouped_reads() {
        use crate::observe::meter::CoreFlowMeter;
        use crate::observe::meter::tests::{admitted, reply_delay, score_pair};
        let recorder = crate::observe::test_support::observation(&honk_config::Config::default());
        recorder.flows.set_recording(true);
        for grouped in [false, true] {
            let (gm, [id, _], ctx) = score_pair();
            let guard = Arc::new(
                recorder
                    .flows
                    .begin(
                        crate::observe::vocab::Network::Tcp,
                        "127.0.0.1:10000".parse().unwrap(),
                        "127.0.0.1:80".parse().unwrap(),
                    )
                    .unwrap(),
            );
            let score =
                CoreFlowMeter::assemble(Some(admitted(&gm, id, &ctx)), Some(Arc::clone(&guard)))
                    .unwrap();
            score.setup_succeeded_tcp(Duration::from_millis(15), true);
            let (attach, mut observer, _peer, counters) =
                attach_with_live_observation(&MemoryBudget::new(8192), true);
            let (_socket, mut progress, _) = attach.accepted();
            let start = Instant::now();
            let mut previous = DirectSnapshot::default();
            let mut cx = Context::from_waker(Waker::noop());
            for (up, ms) in [(false, 0), (true, 10), (false, 30), (false, 830)] {
                progress.add(up, 1, start + Duration::from_millis(ms), None);
                progress.publish();
                if grouped && ms != 830 {
                    continue;
                }
                let Poll::Ready((update, None)) = observer.poll_update(&mut cx) else {
                    panic!("missing Direct snapshot")
                };
                update.observe((previous.upload, previous.download), &score);
                assert_eq!(update.first_response, Some(start));
                assert_eq!(
                    reply_delay(&score),
                    (ms >= 30).then_some(Duration::from_millis(20)),
                    "grouped={grouped} at {ms} ms"
                );
                previous = update;
            }
            let detail = recorder.flows.test_detail(guard.id());
            let steps = detail["trace"]["steps"].as_array().unwrap();
            assert_eq!(
                steps
                    .iter()
                    .filter(|s| s["data"]["milestone"] == "first_reply")
                    .count(),
                1
            );
            assert_eq!((previous.upload, previous.download), (1, 3));
            assert_eq!(counters.upload.load(Ordering::Relaxed), 1);
            assert_eq!(counters.download.load(Ordering::Relaxed), 3);
        }
    }

    #[test]
    fn quiet_attach_publishes_without_waking_unobserved_reader() {
        let budget = MemoryBudget::new(8192);
        for live in [false, true] {
            let (attach, mut observer, _peer, _) = attach_with_live_observation(&budget, live);
            let count = Arc::new(WakeCount::default());
            let waker = Waker::from(Arc::clone(&count));
            let mut cx = Context::from_waker(&waker);
            assert!(observer.poll_update(&mut cx).is_pending());
            let (_socket, progress, wake) = attach.accepted();
            if let Some(wake) = wake {
                wake.wake();
            }
            assert_eq!(count.0.load(Ordering::Relaxed), u64::from(live));
            assert!(
                matches!(observer.poll_update(&mut cx), Poll::Ready((snapshot, None)) if snapshot.attached)
            );
            assert!(observer.poll_update(&mut cx).is_pending());
            progress.finish(DirectOutcome::Cancelled);
            assert_eq!(count.0.load(Ordering::Relaxed), u64::from(live) + 1);
            assert!(
                matches!(observer.poll_update(&mut cx), Poll::Ready((snapshot, Some(DirectOutcome::Cancelled))) if snapshot.attached)
            );
        }
    }
}
