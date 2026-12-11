use std::sync::Arc;
use std::time::Instant;

use honk_outbound::alive::{IpVersion, RouteHealthStamp};
use honk_outbound::group::{
    DialKey, GroupManager, ScoreOutcome, ScoreRoute, SpeculativeIneligible, SpeculativeScore,
};
use parking_lot::Mutex;

use super::TcpRouteExchange;
use crate::observe::meter::CoreFlowMeter;

struct Response {
    manager: Arc<GroupManager>,
    group: String,
    key: DialKey,
    family: IpVersion,
    stamp: RouteHealthStamp,
}

#[derive(Default)]
struct Evidence {
    score: Option<SpeculativeScore>,
    setup: Option<Instant>,
    tx: Option<Instant>,
    rx: Option<Instant>,
    validated: Option<Instant>,
    response: Option<Response>,
}

impl Evidence {
    fn capture(route: Option<&ScoreRoute>) -> Result<Self, SpeculativeIneligible> {
        Ok(Self {
            score: route.map(|r| r.speculate(Instant::now())).transpose()?,
            ..Self::default()
        })
    }

    fn settle(self, outcome: ScoreOutcome, at: Instant) -> bool {
        if self
            .score
            .is_some_and(|score| !score.settle(outcome, self.setup, self.tx, self.rx, at))
        {
            return false;
        }
        if outcome == ScoreOutcome::Success
            && let Some(r) = self.response
        {
            r.manager
                .report_route_response(&r.group, r.key, r.family, r.stamp, None);
        }
        true
    }
}

pub(crate) struct Deferred {
    route: Option<ScoreRoute>,
    evidence: Mutex<Option<Evidence>>,
}

/// The resolver arbiter owns the only success receipt. Dropping it abandons a losing reply.
#[must_use]
pub struct SpeculativeSettlement(Arc<Deferred>);

impl honk_dns::executor::Promotion for SpeculativeSettlement {
    fn promote(self) {
        SpeculativeSettlement::promote(self);
    }
}

impl SpeculativeSettlement {
    pub(crate) fn new(
        route: Option<&ScoreRoute>,
    ) -> Result<(Self, AttemptFeedback), SpeculativeIneligible> {
        let evidence = Evidence::capture(route)?;
        let record = Arc::new(Deferred {
            route: route.cloned(),
            evidence: Mutex::new(Some(evidence)),
        });
        Ok((Self(record.clone()), AttemptFeedback::Deferred(record)))
    }

    pub fn promote(self) -> bool {
        self.0.evidence.lock().take().is_some_and(|e| {
            e.validated
                .is_some_and(|at| e.settle(ScoreOutcome::Success, at))
        })
    }
}

#[derive(Clone)]
pub(crate) enum AttemptFeedback {
    Admitted(CoreFlowMeter),
    Deferred(Arc<Deferred>),
}

impl AttemptFeedback {
    pub(crate) fn setup_succeeded(&self) {
        match self {
            Self::Admitted(m) => m.setup_succeeded(),
            Self::Deferred(d) => {
                if let Some(e) = d.evidence.lock().as_mut() {
                    e.setup.get_or_insert_with(Instant::now);
                }
            }
        }
    }

    pub(crate) fn tx(&self, n: u64) {
        match self {
            Self::Admitted(m) => m.tx(n),
            Self::Deferred(d) => {
                if n != 0
                    && let Some(e) = d.evidence.lock().as_mut()
                {
                    e.tx.get_or_insert_with(Instant::now);
                }
            }
        }
    }

    pub(crate) fn rx(&self, n: u64) {
        match self {
            Self::Admitted(m) => m.rx(n),
            Self::Deferred(d) => {
                if n != 0
                    && let Some(e) = d.evidence.lock().as_mut()
                {
                    e.rx = Some(Instant::now());
                }
            }
        }
    }

    pub(crate) fn finish(&self, outcome: ScoreOutcome) -> bool {
        match self {
            Self::Admitted(m) => {
                m.finish(outcome);
                true
            }
            Self::Deferred(d) => {
                let mut evidence = d.evidence.lock();
                let now = Instant::now();
                if outcome == ScoreOutcome::Success {
                    if let Some(e) = evidence.as_mut() {
                        e.validated = Some(now);
                    }
                    true
                } else {
                    evidence.take().is_some_and(|e| e.settle(outcome, now))
                }
            }
        }
    }

    pub(crate) fn restart(&self) -> Result<(), SpeculativeIneligible> {
        if let Self::Deferred(d) = self {
            *d.evidence.lock() = Some(Evidence::capture(d.route.as_ref())?);
        }
        Ok(())
    }

    pub(super) fn defer_response(
        &self,
        route: &TcpRouteExchange<'_>,
        stamp: RouteHealthStamp,
    ) -> bool {
        let Self::Deferred(d) = self else {
            return false;
        };
        if let Some(e) = d.evidence.lock().as_mut() {
            e.response = Some(Response {
                manager: route.manager.clone(),
                group: route.group.into(),
                key: route.target.key(),
                family: route.family,
                stamp,
            });
        }
        true
    }
}
