use super::lifecycle::STAGE_TIMEOUT;
use super::*;

impl ControlPlane {
    #[cfg(feature = "legacy-tc")]
    pub(super) async fn cleanup_nfqueue_startup_failure(
        &mut self,
        runtime: &mut Option<NfqueueRuntime>,
    ) {
        let Some(runtime) = runtime.as_mut() else {
            return;
        };
        runtime.begin_pending_drain().await;
        if let Err(error) = runtime.shutdown_service().await {
            error!(%error, "failed to stop NFQUEUE after startup failure");
        }
        if let Err(error) = runtime.finish_pending_drain().await {
            error!(%error, "failed to drain NFQUEUE after startup failure");
        }
        self.pending_udp_verdicts = None;
    }

    /// Stop the retained DNS/persistence owners and clean up backend state.
    pub(super) async fn finalize_shutdown(&mut self) -> anyhow::Result<()> {
        let userspace = self.finalize_userspace_shutdown().await;
        info!("shutdown: cleaning up eBPF backend");
        let backend = self.ebpf.write().await.cleanup().await;
        userspace?;
        backend?;
        info!("Control plane stopped");
        Ok(())
    }

    pub(in crate::control) async fn finalize_userspace_shutdown(&mut self) -> anyhow::Result<()> {
        if let Some(worker) = &mut self.uid_worker {
            worker.stop().await;
            self.uid_worker.take();
        }
        let state_tick = self.state_tick.stop_and_join().await;
        info!("shutdown: stopping DNS controller");
        self.dns_controller.shutdown(STAGE_TIMEOUT).await;
        if let Some(mut audit) = self.dns_audit.take() {
            audit.shutdown().await;
        }
        let dns = self.dns_controller.runtime_provider().finish_pause().await;
        let dns_cache = self.dns_controller.cache().await;
        let persistence = dns_cache.lock().await.persistence();
        let persistence = match persistence {
            Some(persistence) => persistence.shutdown().await.map_err(anyhow::Error::from),
            None => Ok(()),
        };
        state_tick?;
        dns?;
        persistence
    }
}
