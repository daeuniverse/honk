//! Process-scoped client DNS history; retained wire is never a clipped RRset.

use super::{Binding, DnsTelemetry};
use crate::observe::{TraceMask, flows::FlowStore};
use std::net::SocketAddr;
use std::sync::{
    Arc, Weak,
    atomic::{AtomicU64, Ordering},
};
use std::time::Duration;

use parking_lot::Mutex;

use honk_dns::executor::DnsOutcome;
use honk_dns::query::{DnsQueryFact, IngressProfile};
use honk_dns::response::presentation::{self, DnsQuestion};
#[cfg(any(test, feature = "native-api"))]
use std::collections::VecDeque;

#[cfg(any(test, feature = "native-api"))]
pub(crate) mod management;
const MAX_BYTES: usize = 8 * 1024 * 1024;

pub(crate) struct DnsRecorder {
    pub(super) flows: Weak<FlowStore>,
    pub(crate) instance: String,
    trace: Arc<TraceMask>,
    row_bytes: usize,
    epoch: AtomicU64,
    inner: Mutex<Ring>,
}

trait RetainedRows: Send + Sync {
    fn len(&self) -> usize;
    fn evict(&mut self) -> Option<usize>;
    #[allow(clippy::too_many_arguments)]
    fn push(
        &mut self,
        sequence: u64,
        source: Option<SocketAddr>,
        question: (DnsQuestion, u16),
        fact: Arc<DnsQueryFact>,
        response: &[u8],
        outcome: (Option<&DnsOutcome>, honk_dns::outcome::RouteSource),
        elapsed: Duration,
        bytes: usize,
    );
    #[cfg(any(test, feature = "native-api"))]
    fn view(&mut self) -> &mut VecDeque<management::Entry>;
}

struct Ring {
    observers: Vec<Weak<Binding>>,
    entries: Box<dyn RetainedRows>,
    bytes: usize,
    sequence: u64,
    limit: usize,
}

impl DnsRecorder {
    pub(crate) fn capture(
        &self,
        query: &DnsTelemetry<'_>,
        source: Option<SocketAddr>,
        outcome: (Option<&DnsOutcome>, honk_dns::outcome::RouteSource),
        response: &[u8],
        elapsed: Duration,
    ) {
        let epoch = self.epoch.load(Ordering::Acquire);
        if !self.recording()
            || query.wire.len() > usize::from(u16::MAX)
            || matches!(query.ingress, IngressProfile::Api)
            || (matches!(query.ingress, IngressProfile::Internal) && source.is_none())
        {
            return;
        }
        let fact = query
            .shared
            .clone()
            .unwrap_or_else(|| Arc::new(DnsQueryFact::parse(query.wire, query.ingress)));
        let Ok(context) = &fact.context else {
            return;
        };
        if context.questions().len() != 1
            || presentation::measure(context, response, usize::MAX).is_err()
        {
            return;
        }
        let Some(qtype) = context.qtype().map(|value| value.get()) else {
            return;
        };
        let cached = outcome.0.is_some_and(DnsOutcome::is_cached);
        let upstream = outcome
            .0
            .filter(|_| !cached)
            .and_then(DnsOutcome::final_upstream);
        let metadata = upstream.map_or(0, str::len);
        let resident = fact.retained_bytes(context);
        if resident
            .saturating_add(response.len())
            .saturating_add(metadata + 2048 + self.row_bytes)
            > MAX_BYTES
        {
            return;
        }
        let Ok(question) = presentation::parsed_question(context) else {
            return;
        };
        let bytes = resident
            + response.len()
            + metadata
            + question.name.capacity()
            + question.rtype.capacity()
            + question.class.capacity()
            + self.row_bytes
            + 256;
        let mut ring = self.inner.lock();
        if !self.trace.active(TraceMask::DNS_HISTORY)
            || self.epoch.load(Ordering::Acquire) != epoch
            || ring.limit == 0
        {
            return;
        }
        let Some(sequence) = ring.sequence.checked_add(1) else {
            return;
        };
        while ring.entries.len() >= ring.limit || ring.bytes + bytes > MAX_BYTES {
            ring.evict();
        }
        ring.sequence = sequence;
        ring.bytes += bytes;
        ring.entries.push(
            sequence,
            source,
            (question, qtype),
            fact,
            response,
            outcome,
            elapsed,
            bytes,
        );
    }
}

impl Drop for DnsRecorder {
    fn drop(&mut self) {
        let owner = std::ptr::from_ref(self);
        self.inner.get_mut().publish(owner, false);
    }
}

impl Ring {
    // Ring -> binding; a replaced owner must never turn off its successor.
    fn publish(&mut self, owner: *const DnsRecorder, active: bool) {
        self.observers.retain(|weak| {
            weak.upgrade().is_some_and(|binding| {
                let bound = binding.owner.read();
                if bound.as_ptr() != owner {
                    return false;
                }
                binding.active.store(active, Ordering::Release);
                true
            })
        });
    }

    fn evict(&mut self) {
        if let Some(bytes) = self.entries.evict() {
            self.bytes -= bytes;
        }
    }
}

impl DnsRecorder {
    pub(crate) fn recording(&self) -> bool {
        self.trace.active(TraceMask::DNS_HISTORY)
    }
}

impl crate::observe::DnsObserver {
    pub(crate) fn attach(&self, recorder: &Arc<DnsRecorder>) {
        let mut ring = recorder.inner.lock();
        let mut owner = self.0.owner.write();
        let next = Arc::downgrade(recorder);
        if !owner.ptr_eq(&next) {
            *owner = next;
            let binding = Arc::downgrade(&self.0);
            // A service may reattach after another recorder temporarily owned it.
            ring.observers
                .retain(|bound| bound.strong_count() != 0 && !bound.ptr_eq(&binding));
            ring.observers.push(binding);
        }
        self.0.active.store(recorder.recording(), Ordering::Release);
    }
}
