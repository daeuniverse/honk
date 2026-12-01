//! Reversible userspace command ownership. Health and subscriptions outlive every packet scope.
use super::*;
use crate::subscription::SubscriptionAuthorizations;
use tokio::sync::oneshot;

pub(super) struct Session {
    pub(super) authorizations: Option<SubscriptionAuthorizations>,
    pub(super) standby_udp: Arc<UdpEndpointPool>,
    pub(super) hooks: crate::embed::ThreadHooks,
}

pub(crate) enum Command {
    SetUid(Option<UidResolver>, oneshot::Sender<()>),
    Flush(oneshot::Sender<anyhow::Result<()>>),
}
impl std::fmt::Debug for Command {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::SetUid(..) => "SetUid",
            Self::Flush(..) => "FlushNetwork",
        })
    }
}
impl Command {
    pub(super) fn refuse(self) {
        if let Self::Flush(reply) = self {
            let _ = reply.send(Err(anyhow::anyhow!(
                "embedded control plane is unavailable"
            )));
        }
    }
}

pub(crate) struct Background {
    health: Option<tokio::task::JoinHandle<()>>,
    maintenance: lifecycle::OwnedTasks,
}
impl Background {
    pub(crate) async fn stop(mut self, plane: &mut ControlPlane) -> anyhow::Result<()> {
        plane.health_task = self.health.take();
        let maintenance = self.maintenance.abort_and_join().await;
        let shutdown = plane.finish_embedded().await;
        maintenance.and(shutdown)
    }

    pub(crate) async fn abort_without_plane(mut self) -> anyhow::Result<()> {
        let health = lifecycle::abort_and_join(&mut self.health).await;
        health.and(self.maintenance.abort_and_join().await)
    }
}

pub(crate) struct Standby {
    pause: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<ControlPlane>,
}
impl Standby {
    pub(crate) fn start(mut plane: ControlPlane) -> Self {
        let (pause, mut receive) = oneshot::channel();
        plane.publish_phase(EnginePhase::Standby);
        let mut commands = plane
            .command_rx
            .take()
            .expect("exclusive Standby command receiver");
        let mut auth = plane
            .embedded
            .as_mut()
            .unwrap()
            .authorizations
            .take()
            .expect("exclusive Standby publisher");
        let drain = plane.drain_tracker.clone();
        let task = tokio::spawn(async move {
            loop {
                let command = tokio::select! {biased; _=&mut receive=>break, command=commands.recv()=>command};
                let Some(command) = command else {
                    break;
                };
                if !plane
                    .dispatch_control_command(command, &drain, &mut auth)
                    .await
                {
                    plane.publish_phase(EnginePhase::Failed);
                    break;
                }
            }
            plane.command_rx = Some(commands);
            plane.embedded.as_mut().unwrap().authorizations = Some(auth);
            plane
        });
        Self { pause, task }
    }
    pub(crate) async fn reclaim(self) -> anyhow::Result<ControlPlane> {
        let _ = self.pause.send(());
        Ok(self.task.await?)
    }
}

impl ControlPlane {
    pub(crate) async fn embedded_background(
        &mut self,
        hooks: crate::embed::ThreadHooks,
    ) -> anyhow::Result<Background> {
        let auth = SubscriptionAuthorizations::new(&self.config.read().await.subscriptions)?;
        self.embedded = Some(Session {
            authorizations: Some(auth),
            standby_udp: self.udp_pool.clone(),
            hooks,
        });
        self.configure_health_loop().await;
        Ok(Background {
            health: self.health_task.take(),
            maintenance: self.start_userspace_maintenance().await,
        })
    }
    pub(super) async fn embedded_command(&mut self, command: Command) {
        if self.embedded.is_none() {
            command.refuse();
            return;
        }
        match command {
            Command::SetUid(resolver, reply) => {
                self.set_uid_resolver(resolver);
                let _ = reply.send(());
            }
            Command::Flush(reply) => {
                let out =
                    honk_outbound::runtime::OutboundRuntimeRegistry::invalidate_network_state(
                        &self.runtime_registry,
                    )
                    .await;
                self.connection_pool.clear();
                let dns = self.dns_service().invalidate_for_network_change().await;
                self.alive_set.notify_network_change();
                let _ = reply.send(out.and(dns));
            }
        }
    }
}
