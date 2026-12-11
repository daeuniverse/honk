use honk_config::dns::DnsConfig;
use honk_dns::{
    cache::{CacheKey, CacheWrite, DnsCacheService, KeyIdentity},
    compiler::compile,
    executor::{
        DnsOutcome, ExchangeError, ExchangeReply, ExchangeRequest, Promotion, QueryInput,
        UpstreamExchange,
    },
    ir::CompiledPipeline,
    outcome::{
        FlightAnswer, FreshCacheEntry, OutcomeStatus, PreferMode, ProjectionPermission, WinningView,
    },
    query::{IngressProfile, QueryContext},
    response::ResponseTemplate,
    wire::build_dns_query,
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

pub(super) struct LoopbackExchange {
    calls: AtomicU64,
    delayed: bool,
    nxdomain: bool,
}

impl LoopbackExchange {
    pub(super) const fn immediate() -> Self {
        Self {
            calls: AtomicU64::new(0),
            delayed: false,
            nxdomain: false,
        }
    }

    pub(super) const fn delayed() -> Self {
        Self {
            calls: AtomicU64::new(0),
            delayed: true,
            nxdomain: false,
        }
    }

    pub(super) const fn nxdomain() -> Self {
        Self {
            calls: AtomicU64::new(0),
            delayed: false,
            nxdomain: true,
        }
    }

    pub(super) fn reset_calls(&self) {
        self.calls.store(0, Ordering::Relaxed);
    }

    pub(super) fn calls(&self) -> u64 {
        self.calls.load(Ordering::Relaxed)
    }
}

pub(super) struct Receipt;
impl Promotion for Receipt {
    fn promote(self) {}
}
impl UpstreamExchange for LoopbackExchange {
    type Promotion = Receipt;
    async fn exchange(
        &self,
        req: ExchangeRequest<'_>,
    ) -> Result<ExchangeReply<Receipt>, ExchangeError> {
        req.submitted.record();
        let raw_query = req.wire;
        self.calls.fetch_add(1, Ordering::Relaxed);
        let qtype = u16::from_be_bytes([
            raw_query[raw_query.len() - 4],
            raw_query[raw_query.len() - 3],
        ]);
        if self.delayed {
            let delay = if qtype == 1 { 50 } else { 100 };
            tokio::time::sleep(Duration::from_micros(delay)).await;
        } else {
            tokio::task::yield_now().await;
        }
        Ok(ExchangeReply {
            wire: response(raw_query, qtype, self.nxdomain).into(),
            promotion: None,
        })
    }
}

pub(super) struct Fixture {
    pub pipeline: Arc<CompiledPipeline>,
    pub cache: Arc<DnsCacheService>,
    pub exchange: Arc<LoopbackExchange>,
}
impl Fixture {
    pub async fn run(&self, wire: &[u8]) -> Result<DnsOutcome, ExchangeError> {
        self.pipeline
            .execute(
                &*self.exchange,
                &self.cache,
                QueryInput::new(wire, IngressProfile::Internal),
                &mut Default::default(),
            )
            .await
    }
    pub fn entry(&self, name: &str) -> (CacheKey, FlightAnswer) {
        let wire = build_dns_query(name, 1);
        let q = QueryContext::parse(&wire).unwrap();
        let wire = response(&wire, 1, false);
        let tpl = ResponseTemplate::validate_owned(&q, wire.into()).unwrap();
        (
            CacheKey {
                identity: KeyIdentity::new(&q, self.pipeline.policy),
                resolve_cache_id: self.pipeline.resolve_cache_id("default").unwrap(),
                asis_dst: None,
            },
            FlightAnswer {
                template: Arc::new(tpl),
                winning_view: WinningView {
                    prefer: PreferMode::Off,
                    project: true,
                },
                status: OutcomeStatus::Accepted,
                projection: ProjectionPermission::Positive(Arc::from([std::net::IpAddr::from([
                    127, 0, 0, 1,
                ])])),
                fresh: FreshCacheEntry {
                    revision: None,
                    expires_at: tokio::time::Instant::now() + Duration::from_secs(300),
                    shared_flight: false,
                },
                resolver: Arc::from("default"),
                leaf: Some(Arc::from("default")),
            },
        )
    }
    pub fn put(&self, k: &CacheKey, a: &FlightAnswer) {
        self.cache
            .publish(
                self.cache.epoch(),
                k,
                None,
                CacheWrite::Positive(a.clone()),
                |_| {},
            )
            .unwrap();
    }
}

pub(super) fn fixture(exchange: Arc<LoopbackExchange>, enabled: bool) -> Arc<Fixture> {
    let mut cfg = DnsConfig::default();
    cfg.cache.enabled = enabled;
    configured(&cfg, exchange)
}
pub(super) fn configured(cfg: &DnsConfig, exchange: Arc<LoopbackExchange>) -> Arc<Fixture> {
    let assets = honk_matcher::geo::GeoAssets::from_bytes(
        None,
        &Default::default(),
        None,
        &Default::default(),
        |_| {},
    );
    let pipeline = compile(
        cfg,
        &assets,
        &mut Default::default(),
        Default::default(),
        &Default::default(),
        [0; 32],
        [0; 32],
    )
    .unwrap();
    Arc::new(Fixture {
        cache: Arc::new(DnsCacheService::new(
            cfg.cache.max_size,
            Some(pipeline.policy),
        )),
        pipeline,
        exchange,
    })
}

fn response(query: &[u8], qtype: u16, nxdomain: bool) -> Vec<u8> {
    let mut response = query.to_vec();
    response[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
    if nxdomain {
        response[3] = 0x83;
        response[8..10].copy_from_slice(&1_u16.to_be_bytes());
        response.extend_from_slice(&[0xc0, 0x0c, 0, 6, 0, 1]);
        response.extend_from_slice(&3600_u32.to_be_bytes());
        response.extend_from_slice(&22_u16.to_be_bytes());
        response.extend_from_slice(&[0, 0]);
        for value in [1_u32, 7200, 3600, 1_209_600, 3600] {
            response.extend_from_slice(&value.to_be_bytes());
        }
        return response;
    }
    response[6..8].copy_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&[0xc0, 0x0c]);
    response.extend_from_slice(&qtype.to_be_bytes());
    response.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
    match qtype {
        1 => response.extend_from_slice(&[0, 4, 127, 0, 0, 1]),
        28 => response.extend_from_slice(&[0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        _ => response.extend_from_slice(&[0, 0]),
    }
    response
}
