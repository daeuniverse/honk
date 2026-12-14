use super::EmbedStartError;
use crate::control::{
    ControlPlane,
    netstack::capture_scope_with_output,
    packet_endpoint::{PacketEndpointOwner, PacketEndpoints, TunPump},
};
use honk_netstack::{MemoryBudget, TxCaps};
use std::{
    future::poll_fn,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
};
use tokio::sync::oneshot;

// start/stop hold the process lease until this worker joins. An unexpected exit,
// including unwind, must withdraw its gate and protector without waiting for stop.
struct UnexpectedExit<'a>(Option<&'a AtomicBool>);
impl Drop for UnexpectedExit<'_> {
    fn drop(&mut self) {
        if let Some(gate) = self.0 {
            gate.store(false, Ordering::Release);
            honk_outbound::util::set_protect_policy(honk_outbound::util::ProtectPolicy::Inactive);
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
    pub(super) fn is_finished(&self) -> bool {
        self.thread.is_finished()
    }

    pub(super) async fn start(
        plane: &mut Option<ControlPlane>,
        fd: std::os::fd::OwnedFd,
        mtu: u16,
        capacity: usize,
        limit: usize,
        gate: Arc<AtomicBool>,
    ) -> Result<Self, EmbedStartError> {
        let budget = MemoryBudget::new(limit);
        let (scope, owner) = capture_scope_with_output(
            u32::from(mtu),
            1,
            64,
            usize::from(mtu.max(1280)),
            TxCaps::NONE,
            &budget,
        )
        .map_err(|_| EmbedStartError::budget(limit))?;
        let id = scope.scope();
        let (endpoints, mut owner, drivers) =
            match PacketEndpoints::start_bare(plane, (scope, owner), capacity).await {
                Ok(parts) => parts,
                Err(_) => {
                    return Err(if budget.used() == 0 {
                        EmbedStartError::budget(limit)
                    } else {
                        EmbedStartError::internal("failed packet startup retained memory")
                    });
                }
            };
        let (stop, mut stopping) = oneshot::channel();
        let (armed, ready) = oneshot::channel();
        let (activate, mut activated) = oneshot::channel::<()>();
        let worker_ep = endpoints.clone();
        let memory = budget.clone();
        let admission = gate.clone();
        let worker = thread::Builder::new().name("honk-tun-pump".into()).spawn(move || -> anyhow::Result<()> {
            tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(async move {
                let mut pump = TunPump::<false, _, Vec<_>>::from_drivers(fd, mtu, drivers, worker_ep.clone(), id, admission.clone(), &memory)?;
                let mut unexpected = UnexpectedExit(Some(&admission));
                let _ = armed.send(());
                let timer = None;
                tokio::pin!(timer);
                let mut opened = false;
                let result = loop {
                    tokio::select! {
                        biased;
                        signal = &mut stopping => {
                            if signal.is_err() { break Err(anyhow::anyhow!("tunnel stop owner dropped")); }
                            unexpected.0 = None;
                            break Ok(());
                        },
                        signal = &mut activated, if !opened => {
                            if signal.is_err() { break Ok(()); }
                            opened = true;
                        },
                        turn = poll_fn(|cx| pump.poll_turn(cx, timer.as_mut())) => match turn {
                            Err(e) => break Err(e),
                            Ok(()) if worker_ep.is_closing() => break Err(anyhow::anyhow!("packet endpoint closed before stop")),
                            Ok(()) => {},
                        },
                    }
                };
                drop(activated);
                drop(unexpected);
                result.and(pump.shutdown().await)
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
            gate.store(true, Ordering::Release);
            endpoints.capture_ready()?;
            activate
                .send(())
                .map_err(|_| anyhow::anyhow!("packet thread stopped before activation"))?;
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
            let (restored, result) = tunnel
                .stop()
                .await
                .map_err(|_| EmbedStartError::internal("packet supervisor panicked"))?;
            *plane = Some(restored);
            return Err(EmbedStartError::tunnel(&result.err().unwrap_or(e), limit));
        }
        Ok(tunnel)
    }
    pub(super) async fn stop(self) -> anyhow::Result<(ControlPlane, anyhow::Result<()>)> {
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
            thread
                .map_err(anyhow::Error::from)
                .and_then(|r| r)
                .and(owner)
                .and(released),
        ))
    }
}
