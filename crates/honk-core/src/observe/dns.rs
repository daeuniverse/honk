//! Where DNS evidence lands: flow steps and the client query log.

use std::{
    net::SocketAddr,
    sync::{Arc, Weak},
    time::Duration,
};

use super::flows::record::StepData;
use honk_dns::executor::DnsOutcome;
use honk_dns::query::IngressProfile;

pub(crate) mod history;

pub(crate) use history::DnsRecorder;

/// The shared fact belongs to these wire bytes and ingress, never to a flow or a cache key.
pub(crate) struct DnsTelemetry<'a> {
    pub(crate) wire: &'a [u8],
    pub(crate) ingress: IngressProfile,
    pub(crate) shared: Option<Arc<honk_dns::query::DnsQueryFact>>,
}

impl<'a> DnsTelemetry<'a> {
    pub(crate) fn new(wire: &'a [u8], ingress: IngressProfile, history: bool) -> Self {
        let shared = (history || honk_outbound::runtime::flow_observation::current().is_some())
            .then(|| super::flows::dns::shared_fact(wire, ingress));
        Self {
            wire,
            ingress,
            shared,
        }
    }
}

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
        query: &DnsTelemetry<'_>,
        source: Option<SocketAddr>,
        (outcome, route): (Option<&DnsOutcome>, honk_dns::outcome::RouteSource),
        response: &[u8],
        elapsed: Duration,
    ) {
        if !self.recording() {
            return;
        }
        let recorder = self.0.owner.read().upgrade();
        if let Some(recorder) = recorder {
            recorder.capture(query, source, (outcome, route), response, elapsed);
        }
    }

    fn binding(
        &self,
        runtime: Option<&crate::dns::runtime::DnsRuntime>,
    ) -> Option<(
        honk_outbound::runtime::flow_observation::FlowObserver,
        super::flows::dns::DnsContext,
    )> {
        let observer = honk_outbound::runtime::flow_observation::current()?;
        let mut binding = super::flows::dns::DnsContext::current();
        let mut context = observer.context();
        if let Some(runtime) = runtime {
            context.generation = runtime.generation().get();
            binding.catalog = runtime.flow_catalog();
        }
        binding.recorder = self.0.owner.read().clone();
        Some((observer.with_context(context), binding))
    }

    pub(crate) fn sync<T>(
        &self,
        runtime: Option<&crate::dns::runtime::DnsRuntime>,
        work: impl FnOnce() -> T,
    ) -> T {
        match self.binding(runtime) {
            Some((observer, binding)) => binding.sync_scope(|| observer.sync_scope(work)),
            None => work(),
        }
    }

    pub(crate) async fn run<T>(
        &self,
        lease: Option<&crate::dns::runtime::RuntimeLease>,
        future: std::pin::Pin<&mut impl Future<Output = T>>,
    ) -> Result<T, crate::dns::runtime::RuntimeCancelled> {
        let operation = std::pin::pin!(async {
            match self.binding(lease.map(|l| l.runtime())) {
                Some((observer, binding)) => binding.scope(observer.scope(future)).await,
                None => future.await,
            }
        });
        match lease {
            Some(lease) => lease.run(operation).await,
            None => Ok(operation.await),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observe::vocab::Network;
    use honk_config::Config;
    use honk_dns::wire::build_dns_query;

    #[test]
    fn rebinding_keeps_each_planes_history_and_flow_demand_independent() {
        use crate::observe::test_support::observation;
        let a = observation(&Config::default());
        let b = observation(&Config::default());
        let service = DnsObserver::default();
        service.attach(&a.dns);
        a.dns.set_recording(true);
        b.dns.set_recording(false);
        assert!(service.recording());
        let query = build_dns_query("plane.test", 1);
        let mut response = query.clone();
        response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
        let record = || {
            service.observe_client(
                &DnsTelemetry::new(
                    &query,
                    IngressProfile::Udp {
                        advertised_size: 512,
                    },
                    service.recording(),
                ),
                None,
                (None, Default::default()),
                &response,
                Duration::ZERO,
            )
        };
        record();
        assert_eq!(a.dns.view().len(), 1);
        service.attach(&b.dns);
        a.dns.set_recording(false);
        b.dns.set_limit(1);
        b.dns.set_recording(true);
        a.dns.set_recording(true);
        a.dns.set_recording(false);
        assert!(service.recording());
        let started = std::time::SystemTime::now();
        record();
        record();
        {
            let view = b.dns.view();
            assert_eq!(view.len(), 1);
            let row = &view[0];
            assert_eq!(
                row.sequence, 2,
                "the evicted row must not become the new owner’s cursor"
            );
            assert!(row.observed_at >= started && row.observed_at <= std::time::SystemTime::now());
            let context = row.fact.context.as_ref().unwrap();
            assert!(row.fact.matches(&query, context.ingress()));
            assert_eq!(&*row.response, response.as_slice());
            assert_eq!(row.question.name, "plane.test.");
            assert_eq!(row.qtype, 1);
            assert_eq!(
                context.ingress(),
                IngressProfile::Udp {
                    advertised_size: 512
                }
            );
            assert_eq!(row.elapsed, Duration::ZERO);
            assert_eq!(row.source, None);
            assert!(!row.cached);
            assert_eq!(row.upstream, None);
            assert_eq!(row.route, honk_dns::outcome::RouteSource::Default);
        }
        assert!(a.dns.view().is_empty());
        b.flows.set_recording(true);
        b.dns.set_recording(false);
        assert!(!service.recording());
        let addr = "127.0.0.1:53".parse().unwrap();
        assert!(b.flows.begin(Network::Udp, addr, addr).is_some());
    }
}
