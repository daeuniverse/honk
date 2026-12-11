use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use super::{
    DnsResources,
    projection::{ProjectionReplacementBenchmark, RoutingProjectionSnapshot},
    runtime::{DnsRuntime, DnsRuntimeParts, DnsServiceProvider, RuntimeGeneration},
};
use crate::routing::Router;
use honk_config::Config;
use honk_dns::{
    cache::{CacheKey, KeyIdentity},
    query::{IngressProfile, QueryContext},
};

pub struct CacheKeyBenchmarkInput {
    query: QueryContext,
    resources: Arc<DnsResources>,
}
impl CacheKeyBenchmarkInput {
    pub fn parse(wire: &[u8]) -> Self {
        Self {
            query: QueryContext::parse_with_profile(
                wire,
                IngressProfile::Udp {
                    advertised_size: 1232,
                },
            )
            .unwrap(),
            resources: DnsResources::for_config(&Default::default()).unwrap(),
        }
    }
    pub fn build(&self) -> CacheKey {
        CacheKey {
            identity: KeyIdentity::new(&self.query, self.resources.pipeline.policy),
            resolve_cache_id: self.resources.pipeline.resolve_cache_id("default").unwrap(),
            asis_dst: None,
        }
    }
}

pub struct ProjectionBenchmark {
    replacement: ProjectionReplacementBenchmark,
}

impl ProjectionBenchmark {
    pub fn new() -> Self {
        Self::with_domains(vec![Arc::<str>::from("projection.example")])
    }

    /// `names` distinct names answered with one IP, observed round-robin.
    pub fn shared_ip(names: usize) -> Self {
        Self::with_domains(
            (0..names)
                .map(|index| Arc::<str>::from(format!("n{index}.projection.example")))
                .collect(),
        )
    }

    fn with_domains(domains: Vec<Arc<str>>) -> Self {
        let rule = honk_config::routing::RoutingRule {
            name: "projection-bench".to_owned(),
            condition: honk_config::routing::RoutingCondition {
                domain: vec!["projection.example".to_owned()],
                ..Default::default()
            },
            outbound: honk_config::routing::RoutingOutbound::Simple("direct".to_owned()),
            priority: 1,
            must: false,
            mark: None,
        };
        let matcher = Arc::new(Router::new(&[rule], "direct").expect("benchmark router"));
        let snapshot = Arc::new(RoutingProjectionSnapshot::new(1, matcher));
        Self {
            replacement: ProjectionReplacementBenchmark::new(
                snapshot,
                domains,
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            ),
        }
    }

    pub fn replace(&mut self) -> u64 {
        self.replacement.replace()
    }
}

impl Default for ProjectionBenchmark {
    fn default() -> Self {
        Self::new()
    }
}

pub struct RuntimeBenchmark {
    provider: Arc<DnsServiceProvider>,
    shared: RuntimeShared,
    next_generation: u64,
}

struct RuntimeShared {
    resources: Arc<DnsResources>,
    router: Arc<Router>,
}

impl RuntimeBenchmark {
    pub fn new() -> Self {
        let config = Config::default();
        let shared = RuntimeShared {
            resources: DnsResources::for_config(&config.dns).unwrap(),
            router: Arc::new(Router::from_config(&config.routing).expect("benchmark router")),
        };
        let initial = runtime(&shared, 1);
        Self {
            provider: Arc::new(DnsServiceProvider::new(initial)),
            shared,
            next_generation: 2,
        }
    }

    pub fn acquire_generation(&self) -> u64 {
        self.provider
            .try_acquire()
            .expect("benchmark DNS runtime is active")
            .runtime()
            .generation()
            .get()
    }

    pub fn publish_next(&mut self) {
        let replacement = runtime(&self.shared, self.next_generation);
        self.next_generation = self.next_generation.saturating_add(1);
        self.provider.prepare_publication(replacement).commit();
    }

    pub async fn shutdown(&self) {
        self.provider.shutdown().await;
    }
}

impl Default for RuntimeBenchmark {
    fn default() -> Self {
        Self::new()
    }
}

pub fn record_observability_event() {
    crate::stats::record_dns_event(crate::stats::DnsStatEvent::CacheHit);
}

/// Validate a raw UDP query and return its derived advertised size.
#[doc(hidden)]
pub fn validate_udp_query_profile(raw: &[u8]) -> u16 {
    match honk_dns::query::validate_exact_dns_query(raw)
        .expect("benchmark query")
        .ingress()
    {
        IngressProfile::Udp { advertised_size } => advertised_size,
        _ => unreachable!("validated UDP query has a UDP ingress profile"),
    }
}

pub fn observability_snapshot_checksum() -> u64 {
    let snapshot = crate::stats::dns::dns_snapshot();
    snapshot
        .cache_hit
        .wrapping_add(snapshot.cache_miss)
        .wrapping_add(snapshot.outcome_error)
}

fn runtime(shared: &RuntimeShared, generation: u64) -> Arc<DnsRuntime> {
    DnsRuntime::new(DnsRuntimeParts {
        generation: RuntimeGeneration::new(generation),
        resources: shared.resources.clone(),
        routing_projection: Arc::new(RoutingProjectionSnapshot::new(
            generation,
            Arc::clone(&shared.router),
        )),
        outbound_runtime: None,
        transport: shared.resources.pool.clone(),
    })
}
