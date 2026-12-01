//! One process subscriber; opening another engine replaces its sinks, not the subscriber.
use super::EmbedLogging;
use crate::{
    logging::{LocalTime, RotatingLogFile},
    native_api::logs::{self, EngineLevel, LogBinding, LogStore},
};
use std::sync::{Arc, OnceLock};
use tracing_subscriber::{EnvFilter, Layer, Registry, prelude::*, reload};

type Sinks = Vec<Box<dyn Layer<Registry> + Send + Sync>>;
struct Global {
    sinks: reload::Handle<Sinks, Registry>,
    level: reload::Handle<EnvFilter, Registry>,
    logs: LogBinding,
}
static GLOBAL: OnceLock<anyhow::Result<Global>> = OnceLock::new();
pub(super) struct Binding {
    handle: &'static Global,
    engine: Option<EngineLevel>,
    initial: Option<String>,
}
impl Binding {
    pub(super) fn open(settings: EmbedLogging, level: &str) -> anyhow::Result<Self> {
        let initial = settings
            .initial_level
            .as_deref()
            .unwrap_or(level)
            .parse::<tracing::level_filters::LevelFilter>()?;
        let filter = EnvFilter::new(format!("{initial},{}", crate::QUIET_LOG_TARGETS));
        let mut sinks: Sinks = Vec::new();
        if let Some(path) = settings.log_file {
            anyhow::ensure!(settings.file_max_bytes != 0, "zero embedded log size");
            let file = RotatingLogFile::open(&path, settings.file_max_bytes)?;
            sinks.push(
                tracing_subscriber::fmt::layer()
                    .with_timer(LocalTime)
                    .with_ansi(false)
                    .with_writer(std::sync::Mutex::new(file))
                    .boxed(),
            );
        }
        if let Some(extra) = settings.extra_layer {
            sinks.push(extra);
        }
        let handle = GLOBAL
            .get_or_init(|| {
                let (sinks, handle) = reload::Layer::new(Sinks::new());
                let (filter, level) = reload::Layer::new(EnvFilter::new("off"));
                let (ring, logs) = logs::tracing_layer();
                tracing_subscriber::registry()
                    .with(sinks.with_filter(filter))
                    .with(ring)
                    .try_init()?;
                Ok(Global {
                    sinks: handle,
                    level,
                    logs,
                })
            })
            .as_ref()
            .map_err(|_| anyhow::anyhow!("global tracing subscriber already owned"))?;
        handle.sinks.reload(sinks)?;
        handle.level.reload(filter.clone())?;
        let mut engine = EngineLevel::default();
        engine.push(handle.level.clone(), filter);
        Ok(Self {
            handle,
            engine: Some(engine),
            initial: settings.initial_level,
        })
    }
    pub(super) fn attach(&mut self, store: &Arc<LogStore>) {
        store.attach_engine_level(self.engine.take().expect("one active log store"));
        if let Some(level) = &self.initial {
            store.set_level(level);
        }
        self.handle.logs.bind(Arc::downgrade(store));
    }
}
impl Drop for Binding {
    fn drop(&mut self) {
        self.handle.logs.bind(Default::default());
        let _ = self.handle.sinks.reload(Vec::new());
    }
}
