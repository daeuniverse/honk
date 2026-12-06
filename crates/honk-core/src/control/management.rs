//! Attach the source recorders to a live control plane.

use super::*;

impl ControlPlane {
    /// Makes the engine record into `native`; runs before the engine serves traffic.
    pub(crate) async fn attach_observation(
        &mut self,
        native: Arc<crate::observe::Observation>,
        owner: Option<Arc<dyn crate::observe::Owner>>,
    ) {
        self.alive_set.enable_health_history();
        super::bootstrap::install_url_member_resolver(
            &self.alive_set,
            self.group_manager.clone(),
            Some(Arc::clone(&native)),
        );
        let config = Arc::clone(&*self.config.read().await);
        let provider = self.dns_controller.runtime_provider();
        let dictionary = {
            let router = self.router.read().await;
            if self.native.is_none() {
                self.connection_tracker.reset_rule_traffic(
                    self.diagnostics.read().generation,
                    router.route_count() + 1,
                );
            }
            crate::observe::flows::kernel::KernelTraceDictionary::prepare(
                native.instance_id(),
                provider.current_generation().get(),
                &router,
                &config,
                &self.active_routing_plan.read().plan,
            )
        };
        if let Some(dictionary) = dictionary
            && let Ok(tc) = self.ebpf.write().await.tc_mut()
        {
            tc.bind_kernel_trace_dictionary(dictionary);
        }
        provider
            .current()
            .bind_flow_catalog(native.catalog.snapshot());
        provider.enable_lifecycle();
        self.dns_controller
            .dns_service()
            .observer
            .attach(&native.dns);
        install_interrupt_callback(
            &self.group_manager.read(),
            &config.groups,
            &self.connection_tracker,
            &self.diagnostics,
            self.diagnostics.read().generation,
            Some(&native),
        );
        self.configuration = Some(Arc::clone(&native.sources));
        self.native = Some(native);
        self.native_owner = owner;
    }
}
