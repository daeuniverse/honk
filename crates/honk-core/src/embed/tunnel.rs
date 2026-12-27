use super::{EmbedStartError, TunnelEvents, TunnelExitCode, TunnelState};
use crate::control::{
    ControlPlane,
    netstack::{DirectRelayFence, PacketScope},
    packet_endpoint::{PacketEndpointOwner, PacketEndpoints},
};
use crate::tun::worker::{PumpError, READ, ReceiveBuffer, TUN, run_bare_tun};
use honk_io::epoll::Poller;
use honk_netstack::MemoryBudget;
use std::{
    net::IpAddr,
    os::fd::AsRawFd,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::Poll,
    thread,
    time::Instant,
};
use tokio::sync::oneshot;

impl TunnelExitCode {
    fn from_pump(error: &anyhow::Error) -> Self {
        match error.downcast_ref::<PumpError>() {
            Some(PumpError::Read | PumpError::Oversized(_)) => Self::ReadError,
            Some(PumpError::Write) => Self::WriteError,
            Some(PumpError::Eof) => Self::Eof,
            None => Self::WorkerError,
        }
    }

    fn state_message(self) -> &'static str {
        match self {
            Self::ReadError | Self::WriteError | Self::Eof | Self::WorkerError => {
                "tunnel I/O failed"
            }
            Self::EndpointClosed => "packet endpoint closed",
            Self::OwnerDropped => "tunnel stop owner dropped",
            Self::WorkerPanic => "tunnel worker panicked",
        }
    }

    fn audit_code(self) -> &'static str {
        match self {
            Self::ReadError => "read_error",
            Self::WriteError => "write_error",
            Self::Eof => "eof",
            Self::WorkerError => "worker_error",
            Self::EndpointClosed => "endpoint_closed",
            Self::OwnerDropped => "owner_dropped",
            Self::WorkerPanic => "worker_panic",
        }
    }
}

// The worker closes admission synchronously on unwind. The packet owner releases
// socket protection only after joining the autonomous work of this capture.
struct UnexpectedExit<'a> {
    gate: &'a AtomicBool,
    suppress_client_aaaa: Option<&'a AtomicBool>,
    events: &'a TunnelEvents,
    epoch: Option<u64>,
    code: TunnelExitCode,
    os_errno: Option<i32>,
}
impl Drop for UnexpectedExit<'_> {
    fn drop(&mut self) {
        self.gate.store(false, Ordering::Release);
        if let Some(policy) = self.suppress_client_aaaa {
            policy.store(false, Ordering::Relaxed);
        }
        if let Some(epoch) = self.epoch {
            let (code, os_errno) = if thread::panicking() {
                (TunnelExitCode::WorkerPanic, None)
            } else {
                (self.code, self.os_errno)
            };
            let changed = self.events.state.send_if_modified(|state| {
                if *state != (TunnelState::Running { epoch }) {
                    return false;
                }
                *state = TunnelState::Failed {
                    epoch,
                    reason: code.state_message().into(),
                    code,
                    os_errno,
                };
                true
            });
            if changed {
                tracing::error!(
                    phase = "failed",
                    reason = code.audit_code(),
                    message = "Embedded tunnel state changed"
                );
            }
        }
    }
}

// Publishes STATE_FAILED on the lock-free state tag only after packet supervision
// finishes, including on unwind, preserving the invariant that `state() == "failed"`
// implies socket protection has already been withdrawn.
struct PublishFailedOnExit<'a>(&'a TunnelEvents);
impl Drop for PublishFailedOnExit<'_> {
    fn drop(&mut self) {
        if matches!(*self.0.state.borrow(), TunnelState::Failed { .. }) {
            self.0.set_state_tag(super::STATE_FAILED);
        }
    }
}

pub(super) struct Tunnel {
    stop: oneshot::Sender<()>,
    thread: thread::JoinHandle<anyhow::Result<()>>,
    owner: PacketEndpointOwner,
    budget: Arc<MemoryBudget>,
}
impl Tunnel {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn start(
        plane: &mut Option<ControlPlane>,
        protect: &mut Option<honk_outbound::util::ProtectLease>,
        (fd, mtu): (std::os::fd::OwnedFd, u16),
        suppress_client_aaaa: Option<Arc<AtomicBool>>,
        udp: (usize, crate::control::udp_endpoint::ReplyIdle),
        limit: usize,
        virtual_dns_ips: Arc<[IpAddr]>,
        gate: Arc<AtomicBool>,
        events: Arc<TunnelEvents>,
    ) -> Result<Self, EmbedStartError> {
        let budget = MemoryBudget::new(limit);
        let (scope, owner) =
            PacketScope::bare_tun(mtu, &budget).map_err(|_| EmbedStartError::budget(limit))?;
        let (endpoints, mut owner, drivers) =
            match PacketEndpoints::start_bare(plane, protect, (scope, owner), udp, virtual_dns_ips)
                .await
            {
                Ok(parts) => parts,
                Err(error) => {
                    return Err(if budget.used() == 0 {
                        EmbedStartError::ResourceBudget {
                            summary: error.to_string(),
                            requested_bytes: None,
                            limit_bytes: Some(limit),
                        }
                    } else {
                        EmbedStartError::internal("failed packet startup retained memory")
                    });
                }
            };
        let (stop, mut stopping) = oneshot::channel();
        let (armed, ready) = oneshot::channel();
        let (activate, mut activated) = oneshot::channel::<()>();
        let (running, running_ack) = oneshot::channel();
        let worker_ep = endpoints.clone();
        let memory = budget.clone();
        let admission = gate.clone();
        let worker = thread::Builder::new().name("honk-tun-pump".into()).spawn(
            move || -> anyhow::Result<()> {
                let _publish_failed = PublishFailedOnExit(&events);
                let mut was_activated = false;
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                    || -> anyhow::Result<()> {
                        let [mut driver] = drivers
                            .try_into()
                            .unwrap_or_else(|_| unreachable!("single bare queue"));
                        let mut unexpected = UnexpectedExit {
                            gate: &admission,
                            suppress_client_aaaa: suppress_client_aaaa.as_deref(),
                            events: &events,
                            epoch: None,
                            code: TunnelExitCode::WorkerError,
                            os_errno: None,
                        };
                        let size = usize::from(mtu.max(1500)) + 1;
                        let _rx = memory
                            .reserve(size + size_of::<ReceiveBuffer>())
                            .ok_or(std::io::ErrorKind::OutOfMemory)
                            .map_err(std::io::Error::from)?;
                        let mut rx = ReceiveBuffer::new(size, false);
                        use nix::fcntl::{FcntlArg, OFlag, fcntl};
                        let flags = OFlag::from_bits_retain(fcntl(&fd, FcntlArg::F_GETFL)?);
                        fcntl(&fd, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK))?;
                        let poller = Poller::new(&memory, 1)?;
                        let fence = DirectRelayFence::new(&memory)?;
                        driver.bind_bare_epoll(&poller, fence.clone())?;
                        poller.add_fd(fd.as_raw_fd(), READ, TUN)?;
                        if let Some(policy) = unexpected.suppress_client_aaaa {
                            policy.store(true, Ordering::Relaxed);
                        }
                        let _ = armed.send(());
                        let mut running = Some(running);
                        let result = run_bare_tun(
                            &fd,
                            &poller,
                            &mut driver,
                            &worker_ep,
                            &admission,
                            &mut rx,
                            |cx| {
                                if let Poll::Ready(signal) = Pin::new(&mut stopping).poll(cx) {
                                    if signal.is_err() && unexpected.epoch.is_some() {
                                        unexpected.code = TunnelExitCode::OwnerDropped;
                                        anyhow::bail!(unexpected.code.state_message());
                                    }
                                    return Ok(None);
                                }
                                if worker_ep.is_closing() {
                                    if unexpected.epoch.is_none() {
                                        return Ok(None);
                                    }
                                    unexpected.code = TunnelExitCode::EndpointClosed;
                                    anyhow::bail!(unexpected.code.state_message());
                                }
                                if running.is_some() {
                                    match Pin::new(&mut activated).poll(cx) {
                                        Poll::Pending => return Ok(Some(false)),
                                        Poll::Ready(Err(_)) => return Ok(None),
                                        Poll::Ready(Ok(())) => (),
                                    }
                                    unexpected.epoch = Some(events.activate());
                                    tracing::info!(
                                        phase = "started",
                                        reason = "activated",
                                        message = "Embedded tunnel state changed"
                                    );
                                    let _ = running.take().unwrap().send(());
                                    #[cfg(test)]
                                    assert!(
                                        !events.panic_worker.swap(false, Ordering::Relaxed),
                                        "injected tunnel worker panic"
                                    );
                                }
                                Ok(Some(true))
                            },
                        );
                        match &result {
                            Ok(()) => was_activated = unexpected.epoch.take().is_some(),
                            Err(error) if unexpected.code == TunnelExitCode::WorkerError => {
                                unexpected.code = TunnelExitCode::from_pump(error);
                                unexpected.os_errno = error
                                    .chain()
                                    .filter_map(|e| e.downcast_ref::<std::io::Error>())
                                    .find_map(std::io::Error::raw_os_error);
                            }
                            Err(_) => (),
                        }
                        drop(unexpected);
                        let removed = poller.del_fd(&fd);
                        fence.close();
                        worker_ep.close();
                        let wake = std::task::Waker::from(poller.wake.clone());
                        let mut cx = std::task::Context::from_waker(&wake);
                        let mut events = [libc::epoll_event { events: 0, u64: 0 }; 64];
                        while !driver.is_returned() {
                            if poller.wake.is_pending() {
                                poller.wake.drain()?;
                            }
                            if !driver.service_closing(&mut cx, Instant::now())
                                && !driver.is_returned()
                            {
                                poller.wait(
                                    honk_io::epoll::earliest(driver.deadline(), None, None, None),
                                    Instant::now(),
                                    &mut events,
                                    &mut Default::default(),
                                )?;
                            }
                        }
                        drop(driver);
                        result.and(removed.map_err(Into::into))
                    },
                ));
                // On unwind the driver has already yielded Abandoned to the parked owner.
                worker_ep.close();
                worker_ep.wait_closed_blocking();
                let result = result.unwrap_or_else(|panic| std::panic::resume_unwind(panic));
                if was_activated {
                    if result.is_ok() {
                        tracing::info!(
                            phase = "stopped",
                            reason = "requested",
                            message = "Embedded tunnel state changed"
                        );
                    } else {
                        tracing::error!(
                            phase = "failed",
                            reason = "cleanup_failed",
                            message = "Embedded tunnel state changed"
                        );
                    }
                }
                result
            },
        );
        let worker = match worker {
            Ok(t) => t,
            Err(e) => {
                endpoints.close();
                drop(endpoints);
                *plane = Some(
                    owner
                        .join_plane()
                        .await
                        .map_err(|_| EmbedStartError::internal("packet supervisor panicked"))?
                        .0,
                );
                return Err(if budget.used() == 0 {
                    EmbedStartError::tunnel(&e.into(), limit)
                } else {
                    EmbedStartError::internal("failed packet thread retained memory")
                });
            }
        };
        let start = async {
            ready.await?;
            owner.bare_ready().await?;
            // Check after the pump and both Direct reactors are actually funded.
            if limit - budget.used() < 4 << 20 {
                return Err(std::io::Error::from(std::io::ErrorKind::OutOfMemory).into());
            }
            gate.store(true, Ordering::Release);
            endpoints.capture_ready()?;
            activate
                .send(())
                .map_err(|_| anyhow::anyhow!("packet thread stopped before activation"))?;
            running_ack.await?;
            Ok::<_, anyhow::Error>(())
        }
        .await;
        if start.is_err() {
            endpoints.close();
        }
        drop(endpoints);
        let tunnel = Self {
            stop,
            thread: worker,
            owner,
            budget,
        };
        if let Err(e) = start {
            let (restored, worker, cleanup) = tunnel
                .stop()
                .await
                .map_err(|_| EmbedStartError::internal("packet supervisor panicked"))?;
            *plane = Some(restored);
            return Err(EmbedStartError::tunnel(
                &worker.and(cleanup).err().unwrap_or(e),
                limit,
            ));
        }
        Ok(tunnel)
    }
    pub(super) async fn stop(
        self,
    ) -> anyhow::Result<(ControlPlane, anyhow::Result<()>, anyhow::Result<()>)> {
        let _ = self.stop.send(());
        let thread = tokio::task::spawn_blocking(move || {
            self.thread
                .join()
                .map_err(|_| anyhow::anyhow!("packet thread panicked"))?
        })
        .await;
        let (plane, owner) = self.owner.join_plane().await?;
        let released = if self.budget.used() == 0 {
            Ok(())
        } else {
            Err(anyhow::anyhow!(
                "packet budget still owns {} bytes",
                self.budget.used()
            ))
        };
        Ok((
            plane,
            thread.map_err(anyhow::Error::from).and_then(|r| r),
            owner.and(released),
        ))
    }
}
