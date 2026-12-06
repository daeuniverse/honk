use super::*;

impl ModeState {
    pub(crate) fn revision(&self) -> u64 {
        self.revision
    }
}

impl DatapathFlagsHandle {
    pub(crate) async fn initialized(&self) -> bool {
        self.inner.lock().await.state.initialized
    }

    /// Optional observation only: retain the applied state on write failure and
    /// retry on the next maintenance pass without fencing business traffic.
    /// `recording` must be a side-effect-free effective Settings snapshot.
    pub(crate) async fn reconcile_kernel_trace(
        &self,
        recording: impl Fn() -> bool,
    ) -> anyhow::Result<()> {
        let mut inner = self.inner.lock().await;
        if !inner.state.initialized || inner.state.trace_enabled == recording() {
            return Ok(());
        }
        let backend = Arc::clone(&inner.backend);
        let mut backend = backend.write().await;
        if !backend.supports_kernel_trace() {
            return Ok(());
        }
        // Demand may have changed while waiting for either publication lock.
        // The callback takes only a synchronous Settings snapshot, never a guard
        // across await; terminal disable cannot be undone by this publisher.
        let enabled = recording();
        if inner.state.trace_enabled == enabled {
            return Ok(());
        }
        let mut next = inner.state.clone();
        next.trace_enabled = enabled;
        let flags = next.compose(&inner.mode_state.read());
        backend
            .set_datapath_flags(flags)
            .context("failed to publish kernel trace admission")?;
        inner.state = next;
        Ok(())
    }
}
