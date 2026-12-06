use crate::subscription::SubscriptionSupervisorHandle;
use honk_config::subscription::Subscription;
use tokio::sync::oneshot;

impl SubscriptionSupervisorHandle {
    pub(crate) async fn deferred_subscriptions(&self) -> anyhow::Result<Vec<Subscription>> {
        let (done, wait) = oneshot::channel();
        self.command_tx
            .send(done.into())
            .await
            .map_err(|_| anyhow::anyhow!("subscription supervisor stopped before snapshot"))?;
        wait.await
            .map_err(|_| anyhow::anyhow!("subscription supervisor stopped during snapshot"))
    }
}
