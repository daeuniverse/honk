use super::{EmbedStartError, TunnelEvents, TunnelExitCode, TunnelState};
use crate::control::{
    ControlPlane,
    netstack::PacketScope,
    packet_endpoint::{PacketEndpointOwner, PacketEndpoints, TunPump},
};
use crate::tun::pump::{PumpError, poll_turns};
use honk_netstack::MemoryBudget;
use std::{
    future::poll_fn,
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::Poll,
    thread,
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

// Publishes STATE_FAILED on the lock-free state tag only after `pump.shutdown()`
// finishes (or unwinds), preserving the invariant that `state() == "failed"`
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
        let id = scope.scope();
        let (endpoints, mut owner, drivers) =
            match PacketEndpoints::start_bare(plane, (scope, owner), udp, virtual_dns_ips).await {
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
        let worker = thread::Builder::new().name("honk-tun-pump".into()).spawn(move || -> anyhow::Result<()> {
            tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(async move {
                let _publish_failed = PublishFailedOnExit(&events);
                let mut pump = TunPump::<false, _, Vec<_>>::from_drivers(fd, mtu, drivers, worker_ep.clone(), id, admission.clone(), &memory)?;
                let mut unexpected = UnexpectedExit { gate: &admission, suppress_client_aaaa: suppress_client_aaaa.as_deref(), events: &events, epoch: None, code: TunnelExitCode::WorkerError, os_errno: None };
                if let Some(policy) = unexpected.suppress_client_aaaa {
                    policy.store(true, Ordering::Relaxed);
                }
                let _ = armed.send(());
                let timer = None;
                tokio::pin!(timer);
                let mut running = Some(running);
                let result = loop {
                    tokio::select! {
                        biased;
                        signal = &mut stopping => {
                            if signal.is_err() {
                                unexpected.code = TunnelExitCode::OwnerDropped;
                                break Err(anyhow::anyhow!(unexpected.code.state_message()));
                            }
                            break Ok(unexpected.epoch.take());
                        },
                        signal = &mut activated, if running.is_some() => {
                            if signal.is_err() { break Ok(None); }
                            unexpected.epoch = Some(events.activate());
                            tracing::info!(phase = "started", reason = "activated", message = "Embedded tunnel state changed");
                            let _ = running.take().unwrap().send(());
                            #[cfg(test)]
                            assert!(!events.panic_worker.swap(false, Ordering::Relaxed), "injected tunnel worker panic");
                        },
                        turn = poll_fn(|cx| poll_turns(cx, |cx| {
                            if worker_ep.is_closing() {
                                return Poll::Ready(Some(Ok(())));
                            }
                            pump.poll_turn(cx, timer.as_mut()).map(|res| match res {
                                Ok(()) if worker_ep.is_closing() => Some(Ok(())),
                                Ok(()) => None,
                                Err(e) => Some(Err(e)),
                            })
                        })), if running.is_none() => match turn {
                            Err(e) => {
                                unexpected.code = TunnelExitCode::from_pump(&e);
                                unexpected.os_errno = e
                                    .chain()
                                    .filter_map(|cause| cause.downcast_ref::<std::io::Error>())
                                    .find_map(std::io::Error::raw_os_error);
                                break Err(e);
                            }
                            Ok(()) => {
                                unexpected.code = TunnelExitCode::EndpointClosed;
                                break Err(anyhow::anyhow!(unexpected.code.state_message()));
                            }
                        },
                    }
                };
                drop(activated);
                drop(unexpected);
                let cleanup = pump.shutdown().await;
                if let Ok(Some(_)) = result {
                    if cleanup.is_ok() {
                        tracing::info!(phase = "stopped", reason = "requested", message = "Embedded tunnel state changed");
                    } else {
                        tracing::error!(phase = "failed", reason = "cleanup_failed", message = "Embedded tunnel state changed");
                    }
                }
                result.and(cleanup)
            })
        });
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
