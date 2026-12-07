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
            self.published.downgrade(),
            Some(Arc::clone(&native)),
        );
        let _reload = self.reload_lock.lock().await;
        let current = self.published.load();
        let config = &current.config;
        let provider = self.dns_controller.runtime_provider();
        let dictionary = {
            let router = &current.router;
            if self.native.is_none() {
                self.connection_tracker
                    .reset_rule_traffic(current.generation, router.route_count() + 1);
            }
            crate::observe::flows::kernel::KernelTraceDictionary::prepare(
                native.instance_id(),
                provider.current_generation().get(),
                router,
                config,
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
            &current.group_manager,
            &config.groups,
            &self.connection_tracker,
            &self.published,
            current.generation,
            Some(&native),
        );
        self.configuration = Some(Arc::clone(&native.sources));
        self.published.publish(PublishedGeneration {
            catalog: Some(native.catalog.snapshot()),
            ..(*current).clone()
        });
        self.native = Some(native);
        self.native_owner = owner;
    }
}
