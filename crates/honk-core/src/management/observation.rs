//! Recorder initialization and read-side state for attached observers.

use crate::observe::{
    DnsRecorder, Events, Observation, TraceMask, catalog::Catalog, flows::FlowStore,
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::SystemTime,
};

impl Observation {
    pub(crate) fn new(
        flows: Arc<FlowStore>,
        catalog: Arc<Catalog>,
        dns: Arc<DnsRecorder>,
        events: Arc<dyn Events>,
        sources: Arc<crate::configuration::AcceptedSources>,
    ) -> Self {
        Self {
            trace: Arc::clone(&flows.trace),
            flows,
            catalog,
            dns,
            events,
            sources,
            reloading: AtomicBool::new(false),
            activated: parking_lot::Mutex::new(None),
        }
    }
    pub(crate) fn reloading(&self) -> bool {
        self.reloading.load(Ordering::Acquire)
    }
    pub(crate) fn activated_at(&self, generation: u64) -> Option<SystemTime> {
        self.activated
            .lock()
            .filter(|(activated, _)| *activated == generation)
            .map(|(_, at)| at)
    }
}

impl TraceMask {
    pub(crate) fn set(&self, bit: u8, enabled: bool) {
        if enabled {
            self.0.fetch_or(bit, Ordering::Release);
        } else {
            self.0.fetch_and(!bit, Ordering::Release);
        }
    }
}

impl crate::control::ControlPlane {
    pub(crate) fn observe_phase(
        &mut self,
    ) -> tokio::sync::watch::Receiver<crate::control::EnginePhase> {
        self.phase
            .get_or_insert_with(|| {
                tokio::sync::watch::channel(crate::control::EnginePhase::default()).0
            })
            .subscribe()
    }
}
