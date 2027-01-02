use std::sync::Arc;

use futures::future::BoxFuture;
use honk_config::Config;

use super::{catalog::NodePages, events::EventHub};
use crate::control::ControlPlane;
use crate::observe::{Events, Observation, Owner, catalog::Catalog, flows::FlowStore};

pub(crate) struct NativeObservation {
    pub(crate) core: Arc<Observation>,
    pub(crate) events: Arc<EventHub>,
    pub(crate) socket_errors: Arc<super::events::SocketErrorEmitter>,
    pub(crate) node_pages: NodePages,
    pub(crate) telemetry: super::telemetry::Telemetry,
    pub(crate) configuration: Arc<super::config::ConfigService>,
    pub(crate) operations: Arc<super::operations::OperationStore>,
    pub(crate) dns: Arc<super::dns::DnsApi>,
    pub(crate) probes: Arc<super::probes::ProbeService>,
    pub(crate) exit_ip: super::exit_ip::ExitIpService,
    pub(crate) logs: Arc<super::logs::LogStore>,
    pub(crate) trace_rate: super::security::RequestRate,
    pub(crate) settings: super::settings::Settings,
    pub(crate) providers: super::providers::ProviderApi,
    pub(crate) degradations: Arc<crate::degradations::Degradations>,
    /// Set once the state db's geodata sources are open.
    pub(crate) geodata: std::sync::OnceLock<Arc<super::geodata::Sources>>,
}

impl NativeObservation {
    #[cfg(test)]
    pub(crate) fn new(config: &Config) -> Self {
        Self::with_degradations(config, Arc::default(), super::AdmissionProfile::Daemon)
    }

    /// Builds the observation for `control` and wires the engine to record into it.
    pub(crate) async fn attach(control: &mut ControlPlane) -> Arc<Self> {
        Self::attach_for(control, super::AdmissionProfile::Daemon).await
    }

    pub(crate) async fn attach_for(
        control: &mut ControlPlane,
        profile: super::AdmissionProfile,
    ) -> Arc<Self> {
        let native = Self::for_plane(control, profile).await;
        control
            .attach_observation(
                Arc::clone(&native.core),
                Some(Arc::clone(&native) as Arc<dyn Owner>),
            )
            .await;
        native
    }

    pub(crate) async fn for_plane(
        control: &ControlPlane,
        profile: super::AdmissionProfile,
    ) -> Arc<Self> {
        let config = Arc::clone(&control.published().load().config);
        let native = Arc::new(Self::with_degradations(
            &config,
            control.degradations_handle(),
            profile,
        ));
        let emitter = Arc::clone(&native.socket_errors);
        control
            .published()
            .load()
            .runtime_registry
            .wireguard_socket_errors()
            .install(move |fact| emitter.report(fact));
        let sink: Arc<dyn crate::stats::SocketErrorSink> = Arc::clone(&native.socket_errors) as _;
        control
            .stats_handle()
            .socket_errors
            .set(Arc::downgrade(&sink))
            .expect("native observation attached once");
        native
    }

    /// `degradations` may already hold startup entries; every later change
    /// publishes `runtime.updated`.
    pub(crate) fn with_degradations(
        config: &Config,
        degradations: Arc<crate::degradations::Degradations>,
        profile: super::AdmissionProfile,
    ) -> Self {
        let instance_id = uuid::Uuid::new_v4().to_string();
        let events = Arc::new(EventHub::new(instance_id.clone()));
        let flows = Arc::new(FlowStore::new(
            instance_id.clone(),
            Arc::clone(&events) as Arc<dyn crate::observe::Events>,
        ));
        flows.set_recording(config.experimental.native_api.record_flows);
        let operations = Arc::new(super::operations::OperationStore::new(
            instance_id.clone(),
            Arc::clone(&events),
        ));
        let configuration = Arc::new(super::config::ConfigService::new(
            profile,
            config.experimental.native_api.clone(),
            config.experimental.clash_api.secret.clone(),
            instance_id.clone(),
            Arc::clone(&operations),
        ));
        let dns = Arc::new(super::dns::DnsApi::new(
            instance_id.clone(),
            config.experimental.native_api.record_dns_log,
            Arc::downgrade(&flows),
        ));
        let probes = Arc::new(super::probes::ProbeService::new(Arc::clone(&operations)));
        let level = super::settings::Level::configured(&config.global.log_level);
        let logs = Arc::new(super::logs::LogStore::new(
            instance_id.clone(),
            config.experimental.native_api.record_logs,
            level.as_str(),
        ));
        let hub = Arc::downgrade(&events);
        degradations.set_notify(Box::new(move || {
            if let Some(hub) = hub.upgrade() {
                hub.runtime_updated();
            }
        }));
        let core = Arc::new(Observation::new(
            flows,
            Arc::new(Catalog::from(config)),
            Arc::clone(&dns.recorder),
            Arc::clone(&events) as Arc<dyn crate::observe::Events>,
            Arc::clone(&configuration.sources),
        ));
        let owner = Self {
            core,
            socket_errors: Arc::new(super::events::SocketErrorEmitter::new(Arc::clone(&events))),
            events,
            node_pages: NodePages::default(),
            telemetry: super::telemetry::Telemetry::new(
                config.experimental.native_api.record_traffic,
            ),
            configuration,
            operations,
            dns,
            exit_ip: super::exit_ip::ExitIpService::new(),
            probes,
            logs,
            trace_rate: super::security::RequestRate::new(),
            settings: super::settings::Settings::new(config),
            providers: super::providers::ProviderApi::new(),
            degradations,
            geodata: Default::default(),
        };
        owner.settings.activate(&owner, config);
        owner
    }

    /// Fixtures that read flows directly stand in for an attached client,
    /// pinned so virtual time cannot expire the attachment grace.
    #[cfg(test)]
    pub(crate) fn attach_for_test(&self) {
        self.settings.pin_for_test(self);
        self.settings.renew(self, super::settings::Demand::FLOWS);
    }
}

impl Owner for NativeObservation {
    fn activate(&self, config: &Config) {
        self.settings.activate(self, config);
        self.configuration.warn_secret_collisions();
        if let Some(geodata) = self.geodata.get() {
            geodata.reload(&config.experimental.native_api);
        }
    }

    fn pause_probes(&self) -> BoxFuture<'_, anyhow::Result<()>> {
        Box::pin(async {
            self.exit_ip.shutdown().await;
            match self.probes.pause().await {
                Ok(()) | Err(super::probes::ProbeLifecycleError::Unavailable) => Ok(()),
                Err(error) => Err(error.into()),
            }
        })
    }
}
