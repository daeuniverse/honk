use super::{DnsResources, upstream_pool::UpstreamPool};
use crate::routing::{GeoRequirements, GeoSourceSet};
use honk_config::{Config, dns::DnsConfig};
use std::sync::Arc;

#[async_trait::async_trait]
pub(crate) trait WireFixture: Send + Sync {
    async fn answer(&self, name: &str, wire: &[u8]) -> anyhow::Result<Vec<u8>>;
}

pub(crate) fn scripted(mut dns: DnsConfig, responder: Arc<dyn WireFixture>) -> Arc<DnsResources> {
    use honk_config::dns::{DnsRequestAction as Q, DnsResponseAction as R};
    let request = dns.routing.effective_request().into_owned();
    let names = request
        .rules
        .iter()
        .map(|r| &r.action)
        .chain(Some(&request.fallback))
        .filter_map(|a| {
            if let Q::Upstream(n) = a {
                Some(n)
            } else {
                None
            }
        })
        .chain(
            dns.routing
                .response
                .rules
                .iter()
                .map(|r| &r.action)
                .chain(Some(&dns.routing.response.fallback))
                .filter_map(|a| {
                    if let R::Upstream(n) = a {
                        Some(n)
                    } else {
                        None
                    }
                }),
        );
    let added: std::collections::BTreeSet<_> = names
        .filter(|n| !dns.upstream.iter().any(|u| &u.name == *n))
        .cloned()
        .collect();
    for name in added {
        dns.upstream.push(honk_config::dns::DnsUpstream {
            name,
            address: "127.0.0.1:53".into(),
            protocol: honk_config::types::DnsProtocol::Udp,
            tls_server_name: None,
            outbound: Some("direct".into()),
        });
    }
    let mut pool = UpstreamPool::new(&dns.upstream).unwrap();
    pool.fixture = Some(responder);
    bound(dns, Arc::new(pool))
}

pub(crate) fn bound(dns: DnsConfig, pool: Arc<UpstreamPool>) -> Arc<DnsResources> {
    let geo = GeoSourceSet::load(&GeoRequirements::for_dns(&dns));
    let prefixes = crate::dns::ecs_probe::known_prefixes(&dns);
    DnsResources::build(
        &Config {
            dns,
            ..Default::default()
        },
        pool,
        &geo,
        &mut Default::default(),
        prefixes,
        None,
    )
    .unwrap()
}

pub(crate) async fn exchange(
    pool: &UpstreamPool,
    name: &str,
    wire: &[u8],
    speculative: bool,
) -> anyhow::Result<honk_dns::executor::ExchangeReply<super::transport::SpeculativeSettlement>> {
    use honk_dns::{
        executor::{ExchangeBudget, ExchangeTarget, exchange_attempts},
        ir::EcsPolicy,
        query::IngressProfile,
    };
    exchange_attempts(
        pool,
        &ExchangeBudget::default(),
        ExchangeTarget::Named(name),
        wire,
        IngressProfile::Internal,
        0,
        EcsPolicy::Inherit,
        speculative,
        &mut Default::default(),
    )
    .await
    .map_err(Into::into)
}

pub(crate) fn answer(
    q: &honk_dns::query::QueryContext,
    wire: Vec<u8>,
    leaf: Option<&str>,
) -> honk_dns::outcome::FlightAnswer {
    use honk_dns::outcome::*;
    FlightAnswer {
        projection: ProjectionPermission::from_answer(q, &wire, OutcomeStatus::Accepted, false),
        template: Arc::new(
            honk_dns::response::ResponseTemplate::validate_owned(q, wire.into()).unwrap(),
        ),
        status: OutcomeStatus::Accepted,
        winning_view: WinningView {
            prefer: PreferMode::Off,
            project: true,
        },
        fresh: FreshCacheEntry {
            revision: None,
            expires_at: tokio::time::Instant::now() + std::time::Duration::from_secs(300),
            shared_flight: false,
        },
        resolver: Arc::from("default"),
        leaf: leaf.map(Into::into),
    }
}

pub(crate) fn put(
    cache: &honk_dns::cache::DnsCacheService,
    key: &honk_dns::cache::CacheKey,
    wire: Vec<u8>,
) -> u64 {
    let q = honk_dns::query::QueryContext::parse_with_profile(
        key.identity.canonical_wire(),
        key.identity.ingress(),
    )
    .unwrap();
    cache
        .publish(
            cache.epoch(),
            key,
            None,
            honk_dns::cache::CacheWrite::Positive(answer(&q, wire, Some("default"))),
            |_| {},
        )
        .unwrap()
}

pub(crate) fn compile(
    dns: &DnsConfig,
    sources: &GeoSourceSet,
    shared: &mut crate::routing::SharedMatchers,
) -> Arc<honk_dns::ir::CompiledPipeline> {
    let req = GeoRequirements::for_dns(dns);
    honk_dns::compiler::compile(
        dns,
        &sources.assets(&req),
        shared,
        Default::default(),
        &Default::default(),
        [0; 32],
        sources.fingerprint_for(&req),
    )
    .unwrap()
}

/// Stop polling the inline lookup once its loopback peer reaches the requested event.
pub(crate) async fn before_resolution<T>(
    lookup: &mut (impl Future + Unpin),
    event: impl Future<Output = T>,
) -> T {
    tokio::select! {
        _ = lookup => panic!("lookup completed before peer event"),
        result = event => result,
    }
}

pub(crate) async fn bootstrap_reply(socket: &tokio::net::UdpSocket, ips: &[std::net::IpAddr]) {
    let mut buf = [0; 512];
    let (n, peer, context) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
            // A test in another process may still send to this port's previous owner.
            if let Ok(context) = honk_dns::query::QueryContext::parse(&buf[..n]) {
                return (n, peer, context);
            }
        }
    })
    .await
    .expect("missing bootstrap packet");
    let response = honk_dns::response::make_address_response(&buf[..n], &context, ips, 60);
    socket.send_to(&response, peer).await.unwrap();
}

/// Global bootstrap settings are isolated to a single libtest child, even under plain cargo test.
pub(crate) async fn bootstrap_peer() -> Option<tokio::net::UdpSocket> {
    if crate::test_support::run_exact_in_child(
        "HONK_NAME_LOOKUP_CHILD",
        std::thread::current().name().unwrap(),
    ) {
        return None;
    }
    let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    honk_outbound::bootstrap::set_global(honk_outbound::bootstrap::BootstrapResolver::parse(
        &peer.local_addr().unwrap().to_string(),
    ));
    Some(peer)
}

pub(crate) fn policy_answer(
    p: &honk_dns::ir::CompiledPipeline,
    domain: &str,
    ty: u16,
    ips: &[std::net::IpAddr],
    forced: Option<&str>,
) -> Result<(honk_dns::outcome::OutcomeStatus, Option<Arc<str>>), honk_dns::executor::ExchangeError>
{
    use honk_dns::{executor::*, query::*};
    struct Answers<'a>(&'a [std::net::IpAddr]);
    impl UpstreamExchange for Answers<'_> {
        type Promotion = super::transport::SpeculativeSettlement;
        async fn exchange(
            &self,
            req: ExchangeRequest<'_>,
        ) -> Result<ExchangeReply<Self::Promotion>, ExchangeError> {
            req.submitted.record();
            let q = QueryContext::parse(req.wire).unwrap();
            Ok(ExchangeReply {
                wire: honk_dns::response::make_address_response(req.wire, &q, self.0, 60).into(),
                promotion: None,
            })
        }
    }
    let wire = honk_dns::wire::build_dns_query(domain, ty);
    let input = QueryInput {
        metadata: DnsRequestMeta::new(None, Some("192.0.2.53:53".parse().unwrap())),
        forced,
        ..QueryInput::new(&wire, IngressProfile::Internal)
    };
    futures::executor::block_on(p.execute(
        &Answers(ips),
        &honk_dns::cache::DnsCacheService::new(8, Some(p.policy)),
        input,
        &mut Default::default(),
    ))
    .map(|o| (o.answer.status, o.answer.leaf))
}

pub(crate) async fn run(
    r: &DnsResources,
    wire: &[u8],
) -> Result<honk_dns::executor::DnsOutcome, honk_dns::executor::ExchangeError> {
    r.resolve(
        &crate::observe::DnsTelemetry::new(wire, honk_dns::query::IngressProfile::Internal, false),
        Default::default(),
        None,
        honk_dns::executor::CacheAccess::Normal,
        true,
        false,
        None,
        None,
    )
    .await
}

#[async_trait::async_trait]
pub(crate) trait TestExchange {
    async fn query(&self, name: &str, wire: &[u8]) -> anyhow::Result<Vec<u8>>;
    async fn query_branch(
        &self,
        name: &str,
        wire: &[u8],
        speculative: bool,
    ) -> anyhow::Result<(Vec<u8>, Option<super::transport::SpeculativeSettlement>)>;
}
#[async_trait::async_trait]
impl TestExchange for UpstreamPool {
    async fn query(&self, name: &str, wire: &[u8]) -> anyhow::Result<Vec<u8>> {
        Ok(exchange(self, name, wire, false).await?.wire.to_vec())
    }
    async fn query_branch(
        &self,
        name: &str,
        wire: &[u8],
        speculative: bool,
    ) -> anyhow::Result<(Vec<u8>, Option<super::transport::SpeculativeSettlement>)> {
        let r = exchange(self, name, wire, speculative).await?;
        Ok((r.wire.to_vec(), r.promotion))
    }
}
