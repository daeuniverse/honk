use super::*;
use honk_config::dns::{DnsConfig, DnsRequestAction, DnsRequestRouting, DnsRouting};
use honk_dns::{
    cache::{CacheKey, CacheWrite, KeyIdentity},
    outcome::{
        FlightAnswer, FreshCacheEntry, OutcomeStatus, PreferMode, ProjectionPermission, WinningView,
    },
    query::{IngressProfile, QueryContext},
    response::ResponseTemplate,
    wire::build_dns_query,
};
use std::sync::Arc;
mod actor;
mod invalidation;
mod restore;
fn test_db(dir: &tempfile::TempDir) -> Arc<CacheDb> {
    Arc::new(CacheDb::in_dir(dir.path()))
}
fn config(ttl: u64) -> DnsConfig {
    let mut c = DnsConfig::default();
    let first = c.upstream[0].clone();
    for name in ["first", "second", "other", "old", "new", "small", "large"] {
        c.upstream.push(honk_config::dns::DnsUpstream {
            name: name.into(),
            ..first.clone()
        });
    }
    c.routing = DnsRouting {
        request: DnsRequestRouting {
            rules: vec![],
            fallback: DnsRequestAction::AsIs,
        },
        ..Default::default()
    };
    c.cache.ttl = ttl;
    c
}
fn pipeline(ttl: u64) -> Arc<CompiledPipeline> {
    crate::dns::DnsResources::for_config(&config(ttl))
        .unwrap()
        .compiled()
        .clone()
}
fn fixture(profile: IngressProfile, tag: &str) -> (CacheKey, Vec<u8>, QueryContext) {
    static P: std::sync::LazyLock<Arc<CompiledPipeline>> =
        std::sync::LazyLock::new(|| pipeline(600));
    let (name, id) = P
        .resolve_cache_id(tag)
        .map_or((tag, P.resolve_cache_id("default").unwrap()), |id| {
            ("example.com", id)
        });
    let wire = build_dns_query(name, 1);
    let q = QueryContext::parse_with_profile(&wire, profile).unwrap();
    let response = honk_dns::response::make_address_response(
        &wire,
        &q,
        &[std::net::IpAddr::from([192, 0, 2, 1])],
        300,
    );
    (
        CacheKey {
            identity: KeyIdentity::new(&q, P.policy),
            resolve_cache_id: id,
            asis_dst: None,
        },
        response,
        q,
    )
}
fn row(key: CacheKey, response: bytes::Bytes, expire_at_unix: u64) -> Put {
    static P: std::sync::LazyLock<Arc<CompiledPipeline>> =
        std::sync::LazyLock::new(|| pipeline(600));
    let leaf = P.resolve_label(key.resolve_cache_id).unwrap().clone();
    Put {
        epoch: 0,
        key,
        response,
        expire_at_unix,
        view: WinningView {
            prefer: PreferMode::Off,
            project: true,
        },
        status: OutcomeStatus::Accepted,
        leaf,
    }
}
fn enqueue(p: &DnsCachePersister, key: CacheKey, wire: bytes::Bytes, expiry: u64) {
    let mut put = row(key, wire, expiry);
    put.epoch = p.epoch.load(std::sync::atomic::Ordering::SeqCst);
    p.enqueue(put);
}
fn fresh_cache(n: usize) -> Arc<DnsCacheService> {
    Arc::new(DnsCacheService::new(n, Some(pipeline(600).policy)))
}
fn publication(
    cache: &DnsCacheService,
    epoch: PublicationEpoch,
    key: &CacheKey,
    response: &[u8],
    ttl: u64,
) -> Option<u64> {
    let q = QueryContext::parse_with_profile(key.identity.canonical_wire(), key.identity.ingress())
        .unwrap();
    let p = pipeline(600);
    let label = p.resolve_label(key.resolve_cache_id).unwrap().clone();
    let a = FlightAnswer {
        template: Arc::new(ResponseTemplate::validate(&q, response).unwrap()),
        winning_view: WinningView {
            prefer: PreferMode::Off,
            project: true,
        },
        status: OutcomeStatus::Accepted,
        projection: ProjectionPermission::from_answer(&q, response, OutcomeStatus::Accepted, false),
        fresh: FreshCacheEntry {
            revision: None,
            expires_at: tokio::time::Instant::now() + std::time::Duration::from_secs(ttl),
            shared_flight: false,
        },
        resolver: label.clone(),
        leaf: Some(label),
    };
    cache.publish(epoch, key, None, CacheWrite::Positive(a), |_| {})
}
