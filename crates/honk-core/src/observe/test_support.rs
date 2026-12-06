use super::*;

#[derive(Default)]
pub(crate) struct EventCounts {
    gaps: std::sync::atomic::AtomicUsize,
    updates: std::sync::atomic::AtomicUsize,
}

impl Events for EventCounts {
    fn generation_changed(&self, _: u64, _: u64) {}
    fn runtime_updated(&self) {}
    fn flow_gap(&self, _: Option<&str>, _: &'static str, _: u64) {
        self.gaps.fetch_add(1, Ordering::Relaxed);
    }
    fn flow_updated(&self, _: &str, _: u64) {
        self.updates.fetch_add(1, Ordering::Relaxed);
    }
}

impl EventCounts {
    pub(crate) fn gaps(&self) -> usize {
        self.gaps.load(Ordering::Relaxed)
    }
    pub(crate) fn updates(&self) -> usize {
        self.updates.load(Ordering::Relaxed)
    }
}

pub(crate) fn observation(config: &Config) -> Arc<Observation> {
    let instance = uuid::Uuid::new_v4().to_string();
    let events: Arc<dyn Events> = Arc::new(EventCounts::default());
    let flows = Arc::new(FlowStore::new(instance.clone(), events.clone()));
    flows.set_recording(false);
    let dns = Arc::new(DnsRecorder::new(
        instance.clone(),
        Arc::downgrade(&flows),
        false,
    ));
    Arc::new(Observation::new(
        flows,
        Arc::new(Catalog::from(config)),
        dns,
        events,
        Arc::default(),
    ))
}

pub(crate) async fn attach(plane: &mut crate::control::ControlPlane) -> Arc<Observation> {
    let config = plane.config_handle().read().await.clone();
    let observation = observation(&config);
    plane.attach_observation(observation.clone(), None).await;
    observation
}
