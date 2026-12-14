//! Engine-side observation contract: identities and evidence the data path
//! records, independent of the native HTTP surface that serves them.

pub(crate) mod catalog;
pub(crate) mod dns;
pub(crate) mod flows;
pub(crate) mod meter;
pub(crate) mod rules;
pub(crate) mod vocab;

pub(crate) use dns::{DnsObserver, DnsRecorder, DnsTelemetry};

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::SystemTime;

use futures::future::BoxFuture;
use honk_config::Config;

use catalog::{Catalog, CatalogIdentity};
use flows::FlowStore;

#[derive(Default)]
pub(crate) struct TraceMask(pub(crate) std::sync::atomic::AtomicU8);
impl TraceMask {
    pub(crate) const FLOWS: u8 = 1;
    pub(crate) const DNS_HISTORY: u8 = 2;
    pub(crate) const EVENTS: u8 = 4;
    pub(crate) fn active(&self, bit: u8) -> bool {
        self.0.load(Ordering::Acquire) & bit != 0
    }
}

/// Where recorded evidence announces itself to readers.
pub(crate) trait Events: Send + Sync {
    fn generation_changed(&self, previous: u64, generation: u64);
    fn runtime_updated(&self);
    fn flow_gap(&self, flow_id: Option<&str>, reason: &'static str, dropped_records: u64);
    fn flow_updated(&self, flow_id: &str, revision: u64);
}

/// The observation surface that owns the recorders' runtime settings.
pub(crate) trait Owner: Send + Sync {
    /// Applies `config`'s recorder settings after a reload that replaced the accepted sources.
    fn activate(&self, config: &Config);
    /// Pauses background probes; an absent or stopped probe worker is success.
    fn pause_probes(&self) -> BoxFuture<'_, anyhow::Result<()>>;
}

/// What the engine records into and the generation bookkeeping readers see.
pub(crate) struct Observation {
    pub(crate) flows: Arc<FlowStore>,
    pub(crate) trace: Arc<TraceMask>,
    pub(crate) catalog: Arc<Catalog>,
    pub(crate) dns: Arc<DnsRecorder>,
    pub(crate) events: Arc<dyn Events>,
    pub(crate) sources: Arc<crate::configuration::AcceptedSources>,
    pub(crate) reloading: AtomicBool,
    pub(crate) activated: parking_lot::Mutex<Option<(u64, SystemTime)>>,
}

/// Marks a configuration activation in progress until dropped.
pub(crate) struct ReloadGuard<'a>(&'a AtomicBool);

impl Drop for ReloadGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl Observation {
    pub(crate) fn instance_id(&self) -> &str {
        &self.dns.instance
    }

    pub(crate) fn begin_reload(&self) -> ReloadGuard<'_> {
        self.reloading.store(true, Ordering::Release);
        ReloadGuard(&self.reloading)
    }

    /// The startup generation has no commit; it becomes active when the engine first runs.
    pub(crate) fn started(&self, generation: u64) {
        self.activated
            .lock()
            .get_or_insert((generation, SystemTime::now()));
    }

    pub(crate) fn committed(&self, identity: Arc<CatalogIdentity>, previous: u64, generation: u64) {
        self.catalog.install_prepared(Arc::clone(&identity));
        self.sources
            .generation_committed(&identity.revision, generation);
        if previous != generation {
            *self.activated.lock() = Some((generation, SystemTime::now()));
            if self.trace.active(TraceMask::EVENTS) {
                self.events.generation_changed(previous, generation);
            }
        }
        if self.trace.active(TraceMask::EVENTS) {
            self.events.runtime_updated();
        }
    }
}

pub(crate) fn timestamp(time: SystemTime) -> String {
    chrono::DateTime::<chrono::Utc>::from(time).to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

#[cfg(test)]
pub(crate) mod test_support;
