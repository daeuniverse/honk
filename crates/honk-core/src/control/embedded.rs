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
    SetUid(Option<UidResolver>, oneshot::Sender<anyhow::Result<()>>),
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
}
impl Background {
    pub(crate) async fn stop(mut self, plane: &mut ControlPlane) -> anyhow::Result<()> {
        plane.health_task = self.health.take();
        plane.finish_embedded().await
    }

    pub(crate) async fn abort_without_plane(mut self) -> anyhow::Result<()> {
        lifecycle::abort_and_join(&mut self.health).await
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
            plane.command_rx = loop {
                let command = tokio::select! {biased; _=&mut receive=>break Some(commands), command=commands.recv()=>command};
                let Some(command) = command else {
                    break Some(commands);
                };
                if !plane
                    .dispatch_control_command(command, &drain, &mut auth)
                    .await
                {
                    plane.publish_phase(EnginePhase::Failed);
                    commands.close();
                    while commands.recv().await.is_some() {}
                    break None;
                }
            };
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
        let auth = SubscriptionAuthorizations::new(&self.published.load().config.subscriptions)?;
        self.embedded = Some(Session {
            authorizations: Some(auth),
            standby_udp: self.udp_pool.clone(),
            hooks,
        });
        self.autonomous_plane = false;
        self.configure_health_loop().await;
        Ok(Background {
            health: self.health_task.take(),
        })
    }
    pub(super) async fn embedded_command(&mut self, command: Command) {
        if self.embedded.is_none() {
            command.refuse();
            return;
        }
        match command {
            Command::SetUid(resolver, reply) => {
                let install = resolver.is_some();
                self.set_uid_resolver(resolver);
                let _ = reply.send(if install && self.uid_worker.is_none() {
                    Err(anyhow::anyhow!("connection UID attribution is unavailable"))
                } else {
                    Ok(())
                });
            }
            Command::Flush(reply) => {
                let _reload = self.reload_lock.lock().await;
                self.dns_controller.resources().pool.invalidate();
                let current = self.published.load();
                let out = current
                    .runtime_registry
                    .invalidate_network_state(|runtime_registry| {
                        self.published.publish(super::PublishedGeneration {
                            runtime_registry,
                            ..(*current).clone()
                        });
                    })
                    .await;
                self.connection_pool.clear();
                let dns = self.dns_service().invalidate_for_network_change().await;
                self.notify_network_change_consumers(true);
                let _ = reply.send(out.and(dns));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn standby_pause_preserves_commands_but_shutdown_drains_permits() {
        let mut plane = super::super::tests::support::control_plane(honk_config::Config::default());
        let background = plane.embedded_background(Default::default()).await.unwrap();
        let tx = plane.command_sender();
        let plane = Standby::start(plane).reclaim().await.unwrap();
        assert!(!tx.is_closed());
        let standby = Standby::start(plane);
        let (reply, ack) = oneshot::channel();
        tx.send(ControlCommand::Embedded(Command::SetUid(None, reply)))
            .await
            .unwrap();
        ack.await.unwrap().unwrap();
        let permit = tx.reserve().await.unwrap();
        tx.send(ControlCommand::Shutdown).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tx.closed().await;
            let (reply, ack) = oneshot::channel();
            permit.send(ControlCommand::Embedded(Command::SetUid(None, reply)));
            assert!(ack.await.is_err());
            let mut plane = standby.reclaim().await.unwrap();
            assert!(plane.command_rx.is_none());
            background.stop(&mut plane).await.unwrap();
        })
        .await
        .expect("Standby left a pre-close command without a consumer");
    }
}
