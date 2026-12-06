//! Where DNS evidence lands: flow steps and the client query log.

use std::{
    net::SocketAddr,
    sync::{Arc, Weak},
    time::Duration,
};

use super::flows::record::StepData;
use crate::dns::{outcome::DnsOutcome, query::IngressProfile};

pub(crate) mod history;

pub(crate) use history::DnsRecorder;

impl DnsRecorder {
    pub(crate) fn record_flow(
        &self,
        context: honk_outbound::runtime::flow_observation::FlowContext,
        data: StepData,
    ) -> bool {
        self.flows.upgrade().is_some_and(|flows| {
            flows.record_step(&context.flow_id, Some(context.generation), data)
        })
    }
}

/// The recorder a DNS service reports to, attached after the service is built.
#[derive(Clone, Default)]
pub(crate) struct DnsObserver(Arc<Binding>);

#[derive(Default)]
struct Binding {
    owner: parking_lot::RwLock<Weak<DnsRecorder>>,
    active: std::sync::atomic::AtomicBool,
}

impl DnsObserver {
    pub(crate) fn recording(&self) -> bool {
        self.0.active.load(std::sync::atomic::Ordering::Acquire)
    }

    pub(crate) fn observe_client(
        &self,
        query: &[u8],
        ingress: IngressProfile,
        source: Option<SocketAddr>,
        outcome: Option<&DnsOutcome>,
        response: &[u8],
        elapsed: Duration,
    ) {
        if !self.recording() {
            return;
        }
        let recorder = self.0.owner.read().upgrade();
        if let Some(recorder) = recorder {
            recorder.capture(query, ingress, source, outcome, response, elapsed);
        }
    }

    /// Captures the recorder for one operation, only inside an observed flow.
    pub(crate) fn operation(&self) -> DnsOperation {
        DnsOperation(
            if honk_outbound::runtime::flow_observation::current().is_some() {
                self.0.owner.read().clone()
            } else {
                Weak::new()
            },
        )
    }
}

pub(crate) struct DnsOperation(Weak<DnsRecorder>);

impl DnsOperation {
    pub(crate) fn scope<F: Future>(&self, operation: F) -> impl Future<Output = F::Output> {
        super::flows::dns::scope_api(self.0.clone(), operation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{dns::forwarder::build_dns_query, observe::vocab::Network};
    use honk_config::Config;

    #[test]
    fn rebinding_keeps_each_planes_history_and_flow_demand_independent() {
        use crate::native_api::observation::NativeObservation;
        let a = NativeObservation::new(&Config::default());
        let b = NativeObservation::new(&Config::default());
        let service = DnsObserver::default();
        service.attach(&a.core.dns);
        a.core.dns.set_recording(true);
        b.core.dns.set_recording(false);
        assert!(service.recording());
        let query = build_dns_query("plane.test", 1);
        let mut response = query.clone();
        response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        let record = || {
            service.observe_client(
                &query,
                IngressProfile::Udp {
                    advertised_size: 512,
                },
                None,
                None,
                &response,
                Duration::ZERO,
            )
        };
        record();
        assert_eq!(a.core.dns.view().len(), 1);
        service.attach(&b.core.dns);
        a.core.dns.set_recording(false);
        b.core.dns.set_recording(true);
        a.core.dns.set_recording(true);
        a.core.dns.set_recording(false);
        assert!(service.recording());
        record();
        assert_eq!(b.core.dns.view().len(), 1);
        assert!(a.core.dns.view().is_empty());
        b.core.flows.set_recording(true);
        b.core.dns.set_recording(false);
        assert!(!service.recording());
        let addr = "127.0.0.1:53".parse().unwrap();
        assert!(b.core.flows.begin(Network::Udp, addr, addr).is_some());
    }
}
