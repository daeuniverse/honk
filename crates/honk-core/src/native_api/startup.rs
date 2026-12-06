//! Bring-up and teardown of the native API for one `run`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Instant, SystemTime};

use anyhow::Context;

use tokio::sync::mpsc;
use tracing::info;

use super::config::ConfigService;
use super::config_write;
use super::logs::{EngineLevel, LogBinding};
use super::observation::NativeObservation;
use super::store::{DatabaseStartup, SourceStore};
use super::{NativeServer, NativeState};
use crate::configuration::SourceUpdate;
use crate::control::{ControlCommand, ControlPlane};
use crate::subscription::SubscriptionSupervisorHandle;

pub(crate) struct DaemonSurface {
    source: super::store::startup::DaemonSource,
    binding: LogBinding,
    engine: EngineLevel,
    observation: Option<Arc<NativeObservation>>,
    runtime: Option<NativeRuntime>,
}

impl DaemonSurface {
    pub(crate) fn install<S, C: 'static, F: 'static>(
        source: super::store::startup::DaemonSource,
        registry: S,
        console: tracing_subscriber::reload::Handle<tracing_subscriber::EnvFilter, C>,
        file: Option<tracing_subscriber::reload::Handle<tracing_subscriber::EnvFilter, F>>,
        filter: tracing_subscriber::EnvFilter,
    ) -> Self
    where
        S: tracing::Subscriber
            + for<'a> tracing_subscriber::registry::LookupSpan<'a>
            + Send
            + Sync
            + 'static,
    {
        use tracing_subscriber::prelude::*;
        let (layer, binding) = super::logs::tracing_layer();
        let mut engine = EngineLevel::default();
        engine.push(console, filter.clone());
        if let Some(file) = file {
            engine.push(file, filter);
        }
        registry.with(layer).init();
        Self {
            source,
            binding,
            engine,
            observation: None,
            runtime: None,
        }
    }
}

#[async_trait::async_trait]
impl crate::DaemonManagement for DaemonSurface {
    fn database(&self) -> Option<(Arc<crate::state::StateDb>, &Path)> {
        self.source
            .database
            .as_ref()
            .map(|db| (db.store.state(), db.store.entry()))
    }
    fn record_database(&mut self) -> anyhow::Result<()> {
        if let Some(db) = &mut self.source.database {
            db.record()?;
        }
        Ok(())
    }
    async fn observation(
        &mut self,
        plane: &ControlPlane,
    ) -> (
        Arc<crate::observe::Observation>,
        Arc<dyn crate::observe::Owner>,
    ) {
        let observation =
            NativeObservation::for_plane(plane, super::AdmissionProfile::Daemon).await;
        self.observation = Some(observation.clone());
        (observation.core.clone(), observation)
    }
    fn attach_provider(&self, auto_update: Arc<std::sync::atomic::AtomicBool>) {
        *self
            .observation
            .as_ref()
            .expect("source recorders attached")
            .providers
            .auto_update
            .write() = Some(auto_update);
    }
    async fn start(&mut self, plane: &mut ControlPlane) -> anyhow::Result<()> {
        let observation = self
            .observation
            .take()
            .expect("native observation attached before binding");
        self.runtime = Some(
            NativeRuntime::start(
                plane,
                observation,
                self.source.started_at,
                self.source.started,
                std::mem::take(&mut self.engine),
                &self.binding,
            )
            .await?,
        );
        Ok(())
    }
    async fn configuration(
        &mut self,
        plane: &mut ControlPlane,
        entry: &Path,
        commands: mpsc::Sender<ControlCommand>,
        subscriptions: SubscriptionSupervisorHandle,
        caches: bool,
    ) -> Box<dyn Fn() -> bool + Send> {
        let service = self
            .runtime
            .as_mut()
            .expect("native listener bound before configuration")
            .start_configuration(
                plane,
                self.source.database.take(),
                self.source.sources.take(),
                entry,
                commands,
                (subscriptions, caches),
            )
            .await;
        Box::new(move || service.request_sighup().is_ok())
    }
    async fn shutdown(&mut self, failed: Option<&ControlPlane>) {
        self.runtime
            .take()
            .expect("native listener bound before shutdown")
            .shutdown(failed)
            .await;
    }
}

/// The native listener and, once started, the configuration coordinator.
pub(crate) struct NativeRuntime {
    server: NativeServer,
    #[cfg(test)]
    pub(crate) listen: std::net::SocketAddr,
    observation: Arc<NativeObservation>,
    /// The coordinator's shutdown; its type is private to `config`.
    stop_configuration: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
}

impl NativeRuntime {
    /// Binds the native listener and serves it.
    pub(crate) async fn start(
        control_plane: &mut ControlPlane,
        observation: Arc<NativeObservation>,
        started_at: SystemTime,
        started: Instant,
        engine_level: EngineLevel,
        log_binding: &LogBinding,
    ) -> anyhow::Result<Self> {
        let listener = {
            let config = control_plane.config_handle();
            let config = config.read().await;
            bind_listener(&config).context("native API listener bind failed")?
        };
        let listen = listener.local_addr()?;
        let state = NativeState::with_observation(
            control_plane,
            Arc::clone(&observation),
            listen,
            started_at,
            started,
        )
        .await?;
        let logs = &observation.logs;
        logs.attach_engine_level(engine_level);
        log_binding.bind(Arc::downgrade(logs));
        let server = NativeServer::start(listener, Arc::new(state));
        info!(target: "honk_core", %listen, message = "native API listener ready");
        Ok(Self {
            server,
            #[cfg(test)]
            listen,
            observation,
            stop_configuration: None,
        })
    }

    /// Attaches the provider view and starts the configuration coordinator.
    pub(crate) async fn start_configuration(
        &mut self,
        control_plane: &mut ControlPlane,
        database: Option<DatabaseStartup>,
        sources: Option<SourceUpdate>,
        config_path: &Path,
        commands: mpsc::Sender<ControlCommand>,
        (subscriptions, caches): (SubscriptionSupervisorHandle, bool),
    ) -> Arc<ConfigService> {
        let observation = &self.observation;
        observation.providers.attach(subscriptions.clone(), caches);
        let service = observation.configuration.clone();
        remove_stale_temporaries(sources.as_ref(), config_path);
        let store = match database {
            Some(database) => SourceStore::Db(database.store),
            None => SourceStore::File(
                sources
                    .as_ref()
                    .and_then(|sources| sources.sources.first())
                    .map_or_else(|| config_path.to_path_buf(), |source| source.path.clone())
                    .into(),
            ),
        };
        let owner = service
            .start(
                store,
                sources,
                honk_config::paths::data_dir().to_path_buf(),
                control_plane.config_handle(),
                control_plane.log_files(),
                control_plane.startup_downgrades(),
                control_plane.diagnostics_handle(),
                commands,
                subscriptions,
            )
            .await;
        self.stop_configuration = Some(Box::pin(owner.shutdown()));
        service
    }

    /// Stops the coordinator, publishes a failed run, then stops the listener.
    pub(crate) async fn shutdown(self, failed: Option<&ControlPlane>) {
        if let Some(stop) = self.stop_configuration {
            stop.await;
        }
        crate::publish_failure(failed).await;
        self.server.shutdown().await;
    }
}

fn bind_listener(config: &honk_config::Config) -> std::io::Result<tokio::net::TcpListener> {
    let listen = config
        .experimental
        .native_api
        .listen
        .parse::<std::net::SocketAddr>()
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
    honk_outbound::util::bind_tcp_listener(listen, config.required_socket_mark())
        .and_then(tokio::net::TcpListener::from_std)
}

/// Sweeps every directory a configuration or geodata write stages into; runs before the
/// coordinator exists, so no temporary file of this process can be caught.
fn remove_stale_temporaries(sources: Option<&SourceUpdate>, config_path: &Path) {
    let files = sources.into_iter().flat_map(|sources| {
        let dependencies = sources
            .dependencies
            .iter()
            .map(|dependency| &dependency.path);
        sources
            .sources
            .iter()
            .map(|source| &source.path)
            .chain(dependencies)
    });
    let directories: BTreeSet<_> = files
        .map(PathBuf::as_path)
        .chain([config_path])
        .filter_map(Path::parent)
        .chain([honk_config::paths::data_dir()])
        .collect();
    for directory in directories {
        for path in config_write::remove_stale_temporaries(directory) {
            info!(target: "honk_core", path = %path.display(), message = "removed stale configuration write temporary file");
        }
    }
}

#[cfg(all(test, target_os = "linux", feature = "packet-ebpf"))]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires real SO_MARK in the disposable VM; run via just test-netns"]
    fn netns_tun_listener_marks_accepted_sockets() {
        std::thread::spawn(|| {
            crate::test_support::netns::enter_with_loopback().unwrap();
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let mut config = honk_config::parser::parse_dae_config(
                        "global { nfqueue_enable: false }\n\
                         datapath {\n backend: tun\n direct: endpoint\n tun {\n\
                         name: honk0\n address4: 198.18.0.1/32\n table: 202\n\
                         rule_priority: 10000\n capture { 0.0.0.0/0 }\n }\n }",
                    )
                    .unwrap();
                    config.global.so_mark_from_dae = 0x37ff_ffff;
                    for listen in ["127.0.0.1:0", "[::1]:0"] {
                        config.experimental.native_api.listen = listen.into();
                        let listener = bind_listener(&config).unwrap();
                        assert_eq!(
                            socket2::SockRef::from(&listener).mark().unwrap(),
                            config.global.effective_so_mark()
                        );
                        tokio::time::timeout(std::time::Duration::from_secs(2), async {
                            let client =
                                tokio::net::TcpStream::connect(listener.local_addr().unwrap())
                                    .await
                                    .unwrap();
                            let (accepted, _) = listener.accept().await.unwrap();
                            assert_eq!(
                                socket2::SockRef::from(&accepted).mark().unwrap(),
                                config.global.effective_so_mark()
                            );
                            drop(client);
                        })
                        .await
                        .unwrap();
                    }
                });
        })
        .join()
        .unwrap();
    }
}
