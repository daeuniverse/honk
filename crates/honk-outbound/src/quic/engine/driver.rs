#[cfg(any(target_os = "linux", target_os = "android"))]
use honk_io::reactor::{Interest, Reactor, ReactorHandler, ReactorWake};
use std::{
    future::poll_fn,
    io,
    net::SocketAddr,
    pin::pin,
    sync::Arc,
    task::Poll,
    time::{Duration, Instant},
};

use parking_lot::Mutex;
use tokio::{sync::Notify, time};

use super::{
    config::QuicClientConfig,
    core::{CoreEvents, DatagramReader, QuicConnCore, WaitSignal},
    error::ConnectionError,
    io::{DriverIo, TxState},
};
use crate::{
    quic::defrag::{DATAGRAM_BATCH_SIZE, DatagramPump},
    runtime::{SharedTask, TaskOwner, spawn_joinable},
    util::SocketAdmission,
};

pub(super) enum TxWake {
    Async(Notify),
    #[cfg(any(target_os = "linux", target_os = "android"))]
    Reactor(Arc<ReactorWake>),
}

pub(super) struct Shared {
    // Order local UDP submission against close or stream reset. Lock before core.
    pub(super) submit: Mutex<()>,
    pub core: Mutex<QuicConnCore>,
    pub tx_wake: TxWake,
    pub signals: [Notify; 8],
    pub protocol_progress: Notify,
    pub remote: SocketAddr,
    pub local: SocketAddr,
}

struct Timers {
    heartbeat: Option<Instant>,
    grace: Option<Instant>,
}
impl Timers {
    fn tick(&mut self, shared: &Shared) -> bool {
        let now = Instant::now();
        if self.grace.is_some_and(|at| at <= now) {
            return false;
        }
        let mut core = shared.core.lock();
        let due = core.timeout().is_some_and(|t| t <= now);
        let events = due.then(|| core.on_timeout_at(now));
        if self.heartbeat.is_some_and(|at| at <= now) {
            if core.conn.is_established() && core.close_reason().is_none() {
                let _ = core.send_ack_eliciting();
            }
            self.heartbeat = core.config.keep_alive.map(|d| now + d);
        }
        drop(core);
        if let Some(events) = events {
            shared.progress(events);
        }
        true
    }
    fn deadline(&mut self, core: &QuicConnCore, pace: Option<Instant>) -> Option<Instant> {
        if core.close_reason().is_some() {
            self.grace
                .get_or_insert_with(|| Instant::now() + Duration::from_secs(2));
        }
        let deadlines = [core.timeout(), pace, self.heartbeat, self.grace];
        deadlines.into_iter().flatten().min()
    }
}
impl Shared {
    // At terminal handoff or teardown there may be no next reactor turn.
    pub(super) fn drain_terminal(&self, pump: &mut dyn DatagramPump, seq: u64) {
        let mut core = self.core.lock();
        while core.drain_datagrams(pump.batch(), DATAGRAM_BATCH_SIZE, 256 * 1024) != 0 {
            drop(core);
            pump.dispatch_batch(seq);
            core = self.core.lock();
        }
    }

    pub(super) fn wake_tx(&self) {
        match &self.tx_wake {
            TxWake::Async(n) => n.notify_one(),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            TxWake::Reactor(w) => w.wake(),
        }
    }

    pub(super) fn receive(
        &self,
        bytes: usize,
        datagrams: usize,
        calls: u64,
        ingest: impl FnOnce(&mut QuicConnCore, Instant, quiche::RecvInfo) -> quiche::Result<()>,
    ) -> io::Result<()> {
        let (events, h3, result) = {
            let mut core = self.core.lock();
            core.udp.rx.bytes += bytes as u64;
            core.udp.rx.datagrams += datagrams as u64;
            core.udp.rx.ios += calls;
            let info = quiche::RecvInfo {
                from: self.remote,
                to: self.local,
            };
            let result = ingest(&mut core, Instant::now(), info);
            let h3 = core.pump_h3();
            let events = core.collect_events();
            // quiche has queued its own close frame on a protocol error; let TX flush it.
            (events, h3, core.close_reason().map_or(result, |_| Ok(())))
        };
        h3.notify();
        self.progress(events);
        result.map_err(io::Error::other)
    }

    pub(super) fn close(&self, code: u64, reason: &[u8]) {
        let events = {
            let _submit = self.submit.lock();
            self.core.lock().close(code, reason)
        };
        self.progress(events);
        self.wake_tx();
    }

    fn progress(&self, events: CoreEvents) {
        self.notify(events);
        self.protocol_progress.notify_waiters();
    }

    pub(super) fn notify(&self, events: CoreEvents) {
        let mut bits = events.signals;
        events.notify();
        while bits != 0 {
            self.signals[bits.trailing_zeros() as usize].notify_waiters();
            bits &= bits - 1;
        }
    }

    pub(super) async fn wait_for<T>(
        &self,
        signal: WaitSignal,
        mut check: impl FnMut(&mut QuicConnCore) -> Poll<T>,
    ) -> T {
        struct Waiting<'a>(&'a Shared, usize, u64);
        impl Drop for Waiting<'_> {
            fn drop(&mut self) {
                let w = &mut self.0.core.lock().waiters;
                if w.epoch[self.1] == self.2 {
                    w.active[self.1] -= 1;
                }
            }
        }
        let i = signal as usize;
        loop {
            let mut changed = pin!(self.signals[i].notified());
            let _waiting = {
                let mut core = self.core.lock();
                if let Poll::Ready(result) = check(&mut core) {
                    return result;
                }
                changed.as_mut().enable();
                core.waiters.active[i] += 1;
                Waiting(self, i, core.waiters.epoch[i])
            };
            changed.await;
        }
    }

    pub(super) async fn handshake(&self) -> Result<(), ConnectionError> {
        self.wait_for(WaitSignal::Handshake, |c| match c.close_reason() {
            Some(e) => Poll::Ready(Err(e.clone())),
            None if c.conn.is_established() => Poll::Ready(Ok(())),
            None => Poll::Pending,
        })
        .await
    }
}

#[cfg(test)]
pub(super) async fn until(deadline: Option<Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(at.into()).await,
        None => std::future::pending().await,
    }
}

struct ExitGuard {
    shared: Arc<Shared>,
    error: Option<io::Error>,
    pump: Option<Box<dyn DatagramPump>>,
    rx_seq: u64,
}

impl ExitGuard {
    fn finish_pump(&mut self) {
        if let Some(pump) = self.pump.take() {
            drop(pump);
            let mut c = self.shared.core.lock();
            c.reader = DatagramReader::Drained;
            drop(c.clock.take());
            drop(c);
            self.shared.signals[WaitSignal::Close as usize].notify_waiters();
        }
    }
}

impl Drop for ExitGuard {
    fn drop(&mut self) {
        let _turn = crate::quic::bridge::WakeTurn::start();
        let cause = self.error.take();
        let error = cause.unwrap_or_else(|| io::ErrorKind::ConnectionAborted.into());
        let mut core = self.shared.core.lock();
        let terminal = core.close_reason().is_some();
        let events = core.carrier_lost(error);
        if self.pump.is_none()
            && let DatagramReader::Direct(slot) = &mut core.reader
        {
            self.pump = slot.take();
        }
        drop(core);
        if terminal && let Some(pump) = &mut self.pump {
            self.shared.drain_terminal(pump.as_mut(), self.rx_seq);
        }
        self.finish_pump();
        self.shared.progress(events);
    }
}

#[derive(Default)]
pub(super) struct Admission {
    pub token: Option<SocketAdmission>,
    #[cfg(test)]
    pub on_release: Option<Box<dyn FnOnce() + Send + Sync>>,
}

impl Admission {
    pub(super) fn new(token: Option<SocketAdmission>) -> Self {
        Self {
            token,
            #[cfg(test)]
            on_release: None,
        }
    }
}

#[cfg(test)]
impl Drop for Admission {
    fn drop(&mut self) {
        if let Some(release) = self.on_release.take() {
            release();
        }
    }
}

// Field order also applies to an unpolled or aborted task: close the FD, publish loss, release admission.
pub(super) struct Driver {
    io: DriverIo,
    exit: ExitGuard,
    _admission: Admission,
}

impl Driver {
    pub(super) fn new(
        io: DriverIo,
        remote: SocketAddr,
        config: Arc<QuicClientConfig>,
        admission: Admission,
    ) -> anyhow::Result<Self> {
        Self::with_ech(io, remote, config, admission, &Default::default())
    }

    pub(super) fn with_ech(
        io: DriverIo,
        remote: SocketAddr,
        config: Arc<QuicClientConfig>,
        admission: Admission,
        discovery: &crate::tls::EchDiscovery,
    ) -> anyhow::Result<Self> {
        let local = io.local(remote);
        let cid = rand::random::<[u8; 16]>();
        let cid = quiche::ConnectionId::from_ref(&cid);
        let core = config.connect(
            &cid,
            local,
            remote,
            io.packet_mtu(config.wire_budget),
            discovery,
        )?;
        Self::from_core(io, local, remote, core, admission)
    }

    pub(super) fn from_core(
        io: DriverIo,
        local: SocketAddr,
        remote: SocketAddr,
        mut core: QuicConnCore,
        admission: Admission,
    ) -> anyhow::Result<Self> {
        core.gso_enabled &= io.supports_gso();
        if let Some(token) = admission.token {
            token.epoch.check()?;
        }
        let tx_wake = match io.udp() {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            Some(_) => TxWake::Reactor(Default::default()),
            _ => TxWake::Async(Notify::new()),
        };
        let shared = Arc::new(Shared {
            submit: Mutex::new(()),
            core: Mutex::new(core),
            tx_wake,
            signals: Default::default(),
            protocol_progress: Notify::new(),
            local,
            remote,
        });
        let exit = ExitGuard {
            shared,
            error: None,
            pump: None,
            rx_seq: 0,
        };
        Ok(Self {
            io,
            exit,
            _admission: admission,
        })
    }

    pub(super) fn shared(&self) -> Arc<Shared> {
        self.exit.shared.clone()
    }

    pub(super) fn start(self, owner: Option<&Arc<TaskOwner>>) -> io::Result<SharedTask> {
        let stop = Arc::new(Notify::new());
        let signal = stop.clone();
        let shared = self.shared();
        spawn_joinable(owner, Some(stop), async move {
            let mut run = std::pin::pin!(self.run());
            tokio::select! {
                biased;
                _ = signal.notified() => {
                    shared.close(0, b"outbound runtime closed");
                    let _ = tokio::time::timeout(Duration::from_secs(2), run).await;
                }
                () = &mut run => (),
            }
        })
    }

    pub(super) async fn run(mut self) {
        let shared = self.shared();
        let (state, interval) = {
            let c = shared.core.lock();
            (TxState::new(c.gso_enabled), c.config.keep_alive)
        };
        let interval = interval.filter(|d| !d.is_zero());
        let heartbeat = interval.map(|d| Instant::now() + d);
        let mut timers = Timers {
            heartbeat,
            grace: None,
        };
        match &shared.tx_wake {
            TxWake::Async(n) => self.exit.error = self.drive(n, state, &mut timers).await.err(),
            #[cfg(any(target_os = "linux", target_os = "android"))]
            TxWake::Reactor(wake) => {
                use direct::{Direct, OWNER};
                let start = || async { Reactor::spawn("honk-quic-io", 1 << 20, 8) };
                let owner = OWNER.get_or_try_init(start).await;
                let Ok(owner) = owner else {
                    self.exit.error = owner.err();
                    return;
                };
                let (done, wait) = tokio::sync::oneshot::channel();
                let direct = Direct(self, done, timers, Some((state, Default::default())));
                if let Ok(_lease) = owner.register(direct, wake.clone()) {
                    let _ = wait.await;
                }
            }
        }
    }

    async fn drive(
        &mut self,
        notify: &Notify,
        state: TxState,
        timers: &mut Timers,
    ) -> io::Result<()> {
        let shared = &self.exit.shared;
        // Each direction borrows its buffer for the entire carrier operation, even across timer turns.
        let mut receive = pin!(self.io.receive(shared));
        let mut transmit = pin!(self.io.transmit(shared, (state, Default::default())));
        let mut wake = pin!(notify.notified());
        let mut timer = pin!(None::<time::Sleep>);
        let mut tx_first = false;
        poll_fn(|cx| {
            // Register before inspecting the core. Bound permit churn to one rearm per turn.
            if wake.as_mut().poll(cx).is_ready() {
                wake.set(notify.notified());
                if wake.as_mut().poll(cx).is_ready() {
                    wake.set(notify.notified());
                    cx.waker().wake_by_ref();
                }
            }
            if !tx_first && let Poll::Ready(result) = receive.as_mut().poll(cx) {
                return Poll::Ready(result);
            }
            if !timers.tick(shared) {
                return Poll::Ready(Ok(()));
            }
            let tx = transmit.as_mut().poll(cx)?;
            if tx_first {
                if let Poll::Ready(result) = receive.as_mut().poll(cx) {
                    return Poll::Ready(result);
                }
                // RX may have queued output after TX parked, without another I/O edge.
                if tx.is_ready() {
                    cx.waker().wake_by_ref();
                }
            }
            // Nested futures can restore the task budget on Pending. Alternate first
            // poll on existing wakes while a write is in flight, not when parked.
            tx_first = !tx_first && tx.is_pending();
            let pace = match tx {
                Poll::Pending => None,
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Ready(Some((state, batch, pace))) => {
                    transmit.set(self.io.transmit(shared, (state, batch)));
                    pace
                }
            };
            // Packing can move the PTO even when the carrier write is still pending.
            let deadline = timers.deadline(&shared.core.lock(), pace);
            if let Some(at) = deadline.map(Into::into) {
                match timer.as_mut().as_pin_mut() {
                    None => timer.set(Some(time::sleep_until(at))),
                    Some(mut sleep) if sleep.deadline() != at => sleep.as_mut().reset(at),
                    _ => (),
                }
                if timer.as_mut().as_pin_mut().unwrap().poll(cx).is_ready() {
                    cx.waker().wake_by_ref();
                }
            } else {
                timer.set(None);
            }
            Poll::Pending
        })
        .await
    }
}

pub(super) async fn shutdown_driver(task: &SharedTask, timeout: Duration) -> bool {
    if let Ok(joined) = tokio::time::timeout(timeout, task.join()).await {
        return joined;
    }
    task.abort();
    task.join().await
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod direct {
    use super::super::tx::TxBatch;
    use super::*;
    use honk_io::udp::ReceiveBatch;
    use std::os::fd::{AsFd, BorrowedFd};
    use tokio::sync::{OnceCell, oneshot::Sender};
    pub(super) static OWNER: OnceCell<Reactor> = OnceCell::const_new();
    type Output = (TxState, TxBatch);
    pub(super) struct Direct(pub Driver, pub Sender<()>, pub Timers, pub Option<Output>);
    impl ReactorHandler for Direct {
        fn fd(&self) -> BorrowedFd<'_> {
            self.0.io.udp().unwrap().socket.as_fd()
        }
        fn failed(&mut self, error: io::Error) {
            self.0.exit.error = Some(error);
        }
        fn drive(&mut self, events: u32, rx: &mut ReceiveBatch) -> io::Result<Option<Interest>> {
            let _turn = crate::quic::bridge::WakeTurn::start();
            let mut next = match self.3 {
                Some(_) => self.drive_io(events, rx)?,
                None => None,
            };
            let exit = &mut self.0.exit;
            let mut core = exit.shared.core.lock();
            if let Some(interest) = &mut next {
                interest.deadline = self.2.deadline(&core, interest.deadline);
            }
            let DatagramReader::Direct(slot) = &mut core.reader else {
                return Ok(next);
            };
            let pump = exit
                .pump
                .get_or_insert_with(|| slot.take().expect("unclaimed direct pump"));
            let count = core.drain_datagrams(pump.batch(), DATAGRAM_BATCH_SIZE, 256 * 1024);
            let more = core.conn.dgram_recv_front_len().is_some();
            let terminal = core.close_reason().is_some();
            let tx_done = next.as_ref().is_none_or(|i| !i.writable);
            let drain_only = terminal && tx_done && (next.is_none() || core.conn.is_draining());
            drop(core);
            if count != 0 {
                pump.dispatch_batch(exit.rx_seq);
            }
            if more {
                // Once TX retires, only the queued prefix owns this slot, not new socket I/O.
                if drain_only {
                    self.3 = None;
                }
                let interest = next.get_or_insert_default();
                interest.deadline = interest.deadline.into_iter().chain([Instant::now()]).min();
            } else if terminal {
                exit.finish_pump();
            }
            Ok(next)
        }
    }
    impl Direct {
        fn drive_io(&mut self, events: u32, rx: &mut ReceiveBatch) -> io::Result<Option<Interest>> {
            let Direct(driver, _done, timers, output) = self;
            let (tx, batch) = output.as_mut().unwrap();
            let shared = &driver.exit.shared;
            let io = &driver.io;
            if events & (libc::EPOLLIN | libc::EPOLLERR | libc::EPOLLHUP) as u32 != 0 && {
                let c = shared.core.lock();
                // Older frames keep the previous pre-syscall watermark until fully drained.
                let read = c.clock.is_none() || c.conn.dgram_recv_front_len().is_none();
                if read {
                    driver.exit.rx_seq = c.clock.as_ref().map_or(0, |clock| clock.snapshot());
                }
                read
            } {
                let drained = io.receive_direct(shared, rx)?;
                if events & libc::EPOLLHUP as u32 != 0 {
                    // Level-triggered HUP schedules another turn after a full batch.
                    return Ok((!drained).then(Interest::default));
                }
            }
            if !timers.tick(shared) {
                return Ok(None);
            }
            let writable = events & libc::EPOLLOUT as u32 != 0;
            io.transmit_direct(shared, tx, batch, writable)
        }
    }
}
