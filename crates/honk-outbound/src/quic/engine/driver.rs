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
    core::{QuicConnCore, WaitSignal, Waiters},
    error::ConnectionError,
    io::{DriverIo, TxState},
};
use crate::{
    runtime::{SharedTask, TaskOwner, spawn_joinable},
    util::SocketAdmission,
};

pub(super) struct Shared {
    // Order local UDP submission against close or stream reset. Lock before core.
    pub(super) submit: Mutex<()>,
    pub core: Mutex<QuicConnCore>,
    pub tx_wake: Notify,
    pub protocol_progress: Notify,
    pub remote: SocketAddr,
    pub local: SocketAddr,
}

impl Shared {
    pub(super) fn receive<'a>(
        &self,
        packets: impl IntoIterator<Item = (&'a mut [u8], quiche::RecvInfo)>,
        bytes: usize,
        datagrams: usize,
        calls: u64,
    ) -> io::Result<()> {
        let (events, h3, result) = {
            let mut core = self.core.lock();
            core.udp.rx.bytes += bytes as u64;
            core.udp.rx.datagrams += datagrams as u64;
            core.udp.rx.ios += calls;
            let result = core.on_recv_batch(Instant::now(), packets);
            let h3 = core.pump_h3();
            let events = core.collect_events();
            // quiche has queued its own close frame on a protocol error; let TX flush it.
            (events, h3, core.close_reason().map_or(result, |_| Ok(())))
        };
        h3.notify();
        events.notify();
        self.protocol_progress.notify_waiters();
        result.map_err(io::Error::other)
    }

    pub(super) fn close(&self, code: u64, reason: &[u8]) {
        let events = {
            let _submit = self.submit.lock();
            self.core.lock().close(code, reason)
        };
        events.notify();
        self.protocol_progress.notify_waiters();
        self.tx_wake.notify_one();
    }

    pub(super) async fn wait_for<T>(
        &self,
        select: impl Fn(&mut Waiters) -> &mut WaitSignal,
        mut check: impl FnMut(&mut QuicConnCore) -> Poll<T>,
    ) -> T {
        loop {
            let changed = {
                let mut core = self.core.lock();
                if let Poll::Ready(result) = check(&mut core) {
                    return result;
                }
                // A broadcast covers futures created before unlock, even before first poll.
                select(&mut core.waiters)
                    .get_or_insert_with(Default::default)
                    .clone()
                    .notified_owned()
            };
            changed.await;
        }
    }

    pub(super) async fn handshake(&self) -> Result<(), ConnectionError> {
        self.wait_for(
            |w| &mut w.handshake,
            |c| {
                if let Some(e) = c.close_reason() {
                    return Poll::Ready(Err(e.clone()));
                }
                if c.conn.is_established() {
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending
            },
        )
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
}

impl Drop for ExitGuard {
    fn drop(&mut self) {
        let error = self
            .error
            .take()
            .unwrap_or_else(|| io::ErrorKind::ConnectionAborted.into());
        let events = self.shared.core.lock().carrier_lost(error);
        events.notify();
        self.shared.protocol_progress.notify_waiters();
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
        let core = config.connect(
            &quiche::ConnectionId::from_ref(&cid),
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
        let shared = Arc::new(Shared {
            submit: Mutex::new(()),
            core: Mutex::new(core),
            tx_wake: Notify::new(),
            protocol_progress: Notify::new(),
            local,
            remote,
        });
        Ok(Self {
            io,
            exit: ExitGuard {
                shared,
                error: None,
            },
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
        self.exit.error = self.drive().await.err();
    }

    async fn drive(&self) -> io::Result<()> {
        let shared = &self.exit.shared;
        // Each direction borrows its buffer for the entire carrier operation, even across timer turns.
        let mut receive = pin!(self.io.receive(shared));
        let (state, interval) = {
            let core = shared.core.lock();
            (
                TxState::new(core.gso_enabled),
                core.config.keep_alive.filter(|d| !d.is_zero()),
            )
        };
        let mut transmit = pin!(self.io.transmit(shared, (state, Default::default())));
        let mut wake = pin!(shared.tx_wake.notified());
        let mut timer = pin!(None::<time::Sleep>);
        let mut heartbeat = interval.map(|d| Instant::now() + d);
        let mut grace = None;
        let mut tx_first = false;
        poll_fn(|cx| {
            // Register before inspecting the core. Bound permit churn to one rearm per turn.
            if wake.as_mut().poll(cx).is_ready() {
                wake.set(shared.tx_wake.notified());
                if wake.as_mut().poll(cx).is_ready() {
                    wake.set(shared.tx_wake.notified());
                    cx.waker().wake_by_ref();
                }
            }
            if !tx_first && let Poll::Ready(result) = receive.as_mut().poll(cx) {
                return Poll::Ready(result);
            }
            let now = Instant::now();
            if grace.is_some_and(|at| at <= now) {
                return Poll::Ready(Ok(()));
            }
            let mut core = shared.core.lock();
            let due = core.timeout().is_some_and(|t| t <= now);
            let events = due.then(|| core.on_timeout_at(now));
            if heartbeat.is_some_and(|at| at <= now) {
                if core.conn.is_established() && core.close_reason().is_none() {
                    let _ = core.send_ack_eliciting();
                }
                heartbeat = interval.map(|d| now + d);
            }
            drop(core);
            if let Some(events) = events {
                events.notify();
                shared.protocol_progress.notify_waiters();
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
            let core = shared.core.lock();
            if core.close_reason().is_some() {
                grace.get_or_insert_with(|| Instant::now() + Duration::from_secs(2));
            }
            let deadlines = [core.timeout(), pace, heartbeat, grace];
            drop(core);
            if let Some(at) = deadlines.into_iter().flatten().min().map(Into::into) {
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
