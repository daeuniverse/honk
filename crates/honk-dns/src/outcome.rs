use crate::{
    query::QueryContext,
    response::{ResponseTemplate, is_truncated, response_rcode},
    wire::extract_ips_with_ttl,
};
use std::{net::IpAddr, sync::Arc};
use tokio::time::Instant;

pub use honk_config::dns::pipeline::Prefer as PreferMode;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub enum RouteSource {
    #[default]
    #[serde(rename = "default")]
    Default,
    #[serde(rename = "dns.routing")]
    Routing,
    #[serde(rename = "forced")]
    Forced,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum OutcomeStatus {
    Accepted,
    Rejected,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub struct WinningView {
    pub prefer: PreferMode,
    pub project: bool,
}

const _: () = assert!(size_of::<WinningView>() == 2);

impl WinningView {
    pub fn encode(self) -> [u8; 2] {
        [
            match self.prefer {
                PreferMode::Off => 0,
                PreferMode::Ipv4 => 1,
                PreferMode::Ipv6 => 2,
            },
            self.project.into(),
        ]
    }

    pub fn decode(bytes: [u8; 2]) -> Option<Self> {
        let prefer = match bytes[0] {
            0 => PreferMode::Off,
            1 => PreferMode::Ipv4,
            2 => PreferMode::Ipv6,
            _ => return None,
        };
        (bytes[1] <= 1).then_some(Self {
            prefer,
            project: bytes[1] == 1,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectionPermission {
    Positive(Arc<[IpAddr]>),
    ClearFamily,
    ClearName,
    Retain,
}

impl ProjectionPermission {
    pub fn from_answer(
        query: &QueryContext,
        wire: &[u8],
        status: OutcomeStatus,
        reply: bool,
    ) -> Self {
        let family = query.qtype().map(|v| v.get());
        if status == OutcomeStatus::Rejected
            || is_truncated(wire)
            || query.qclass().is_none_or(|v| v.get() != 1)
        {
            return Self::Retain;
        }
        match response_rcode(wire) {
            Ok(3) if !reply => Self::ClearName,
            Ok(0) if matches!(family, Some(1 | 28)) => {
                let ips: Vec<_> = extract_ips_with_ttl(wire)
                    .into_iter()
                    .map(|(ip, _)| ip)
                    .filter(|ip| ip.is_ipv4() == (family == Some(1)))
                    .filter(|ip| {
                        !reply || {
                            let addr = ip.to_canonical();
                            !addr.is_loopback() && !addr.is_unspecified()
                        }
                    })
                    .collect();
                if !ips.is_empty() {
                    Self::Positive(ips.into())
                } else if !reply && wire.get(6..8) == Some(&[0, 0]) {
                    Self::ClearFamily
                } else {
                    Self::Retain
                }
            }
            _ => Self::Retain,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct FreshCacheEntry {
    pub revision: Option<u64>,
    pub expires_at: Instant,
    pub shared_flight: bool,
}

#[derive(Debug, Clone)]
pub struct FlightAnswer {
    pub template: Arc<ResponseTemplate>,
    pub winning_view: WinningView,
    pub status: OutcomeStatus,
    pub projection: ProjectionPermission,
    pub fresh: FreshCacheEntry,
    pub resolver: Arc<str>,
    pub leaf: Option<Arc<str>>,
}

#[derive(Debug, Clone, Default)]
pub struct Events {
    pub exchange_budget_exceeded: u32,
    pub parallel_loser_cancelled: u32,
    pub fallback_hedged: u32,
    pub persistence_oversize_dropped: u32,
    pub swr_refresh_dropped: u32,
    pub swr_refresh_failed: u32,
    pub node_host_lookup_failed: u32,
    pub cache_bypassed: u32,
    pub projection_suppressed: u32,
}

impl Events {
    /// Apply at raw admission and after encoding; the first refusal ends this row, not its batch.
    pub fn permits_persistence_bytes(&mut self, bytes: usize) -> bool {
        if bytes <= 4096 {
            true
        } else {
            self.persistence_oversize_dropped += 1;
            false
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "step", content = "value", rename_all = "snake_case")]
pub enum StepTrace {
    Rule(Option<usize>),
    NodeHost {
        qtype: u16,
        rule: Option<usize>,
        target: Option<String>,
    },
    Exchange {
        resolve_cache_id: u16,
        speculative: bool,
        address: u8,
    },
    Response {
        resolver: String,
        table: usize,
        rule: Option<usize>,
        target: Option<u16>,
    },
    Enter {
        group: u16,
        lane: usize,
    },
    Leave,
    Branch(usize),
    CacheHit,
    Alias,
}

pub enum Evidence<'a> {
    Decision {
        domain: &'a str,
        qtype: u16,
        source: Option<IpAddr>,
        response: Option<(&'a str, &'a [u8])>,
        tested: &'a [usize],
        selected: Option<usize>,
    },
    CacheHit,
    CacheMiss,
    Stale,
    Joined,
    Retry,
    Overloaded,
}

pub trait EvidenceSink: std::fmt::Debug + Send + Sync {
    fn observing(&self) -> bool;
    fn record(&self, event: Evidence<'_>);
}

#[derive(Debug, Default)]
pub struct BranchTrace {
    pub sink: Option<Arc<dyn EvidenceSink>>,
    pub events: Events,
    pub steps: Option<Vec<StepTrace>>,
    pub truncated: bool,
    pub(crate) first_source: Option<RouteSource>,
    pub(crate) hedge_pending: bool,
    dispatched: bool,
}

impl BranchTrace {
    pub fn new(capture: bool) -> Self {
        Self {
            sink: None,
            steps: capture.then(Vec::new),
            ..Self::default()
        }
    }

    pub(crate) fn observing(&self) -> bool {
        self.sink.as_ref().is_some_and(|s| s.observing())
    }

    pub(crate) fn record(&self, event: Evidence<'_>) {
        if let Some(s) = &self.sink {
            s.record(event);
        }
    }

    pub(crate) fn step(&mut self, s: StepTrace) {
        if let Some(v) = &mut self.steps {
            if v.len() < 128 {
                v.push(s);
            } else {
                self.truncated = true;
            }
        }
    }

    pub(crate) fn rule(&mut self, index: Option<usize>) {
        self.first_source.get_or_insert(if index.is_some() {
            RouteSource::Routing
        } else {
            RouteSource::Default
        });
        self.step(StepTrace::Rule(index));
    }

    pub(crate) fn dispatched(&mut self) {
        self.dispatched = true;
        self.events.fallback_hedged += u32::from(std::mem::take(&mut self.hedge_pending));
    }

    pub(crate) fn merge(&mut self, mut other: Self) {
        if other.dispatched {
            self.dispatched();
        }
        self.truncated |= other.truncated;
        let a = &mut self.events;
        let b = other.events;
        a.exchange_budget_exceeded += b.exchange_budget_exceeded;
        a.parallel_loser_cancelled += b.parallel_loser_cancelled;
        a.fallback_hedged += b.fallback_hedged;
        a.persistence_oversize_dropped += b.persistence_oversize_dropped;
        a.swr_refresh_dropped += b.swr_refresh_dropped;
        a.swr_refresh_failed += b.swr_refresh_failed;
        a.node_host_lookup_failed += b.node_host_lookup_failed;
        a.cache_bypassed += b.cache_bypassed;
        a.projection_suppressed += b.projection_suppressed;
        if let (Some(v), Some(extra)) = (&mut self.steps, other.steps.take()) {
            self.truncated |= extra.len() > 128 - v.len();
            v.extend(extra.into_iter().take(128 - v.len()));
        }
    }
}
