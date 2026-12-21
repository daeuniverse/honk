use super::*;
use parking_lot::MutexGuard;
use std::collections::VecDeque;
use std::ops::Deref;

use std::time::SystemTime;

pub(crate) struct Entry {
    pub(crate) sequence: u64,
    pub(crate) observed_at: SystemTime,
    pub(crate) source: Option<SocketAddr>,
    pub(crate) question: DnsQuestion,
    pub(crate) qtype: u16,
    pub(crate) fact: Arc<DnsQueryFact>,
    pub(crate) response: Box<[u8]>,
    pub(crate) cached: bool,
    pub(crate) upstream: Option<Box<str>>,
    pub(crate) route: honk_dns::outcome::RouteSource,
    pub(crate) elapsed: Duration,
    bytes: usize,
}

impl RetainedRows for VecDeque<Entry> {
    fn len(&self) -> usize {
        VecDeque::len(self)
    }
    fn evict(&mut self) -> Option<usize> {
        self.pop_front().map(|row| row.bytes)
    }
    fn push(
        &mut self,
        sequence: u64,
        source: Option<SocketAddr>,
        (question, qtype): (DnsQuestion, u16),
        fact: Arc<DnsQueryFact>,
        response: &[u8],
        (outcome, route): (Option<&DnsOutcome>, honk_dns::outcome::RouteSource),
        elapsed: Duration,
        bytes: usize,
    ) {
        let cached = outcome.is_some_and(DnsOutcome::is_cached);
        self.push_back(Entry {
            sequence,
            observed_at: SystemTime::now(),
            source,
            question,
            qtype,
            fact,
            response: response.into(),
            cached,
            upstream: outcome
                .filter(|_| !cached)
                .and_then(DnsOutcome::final_upstream)
                .map(Into::into),
            route: outcome.map_or(route, |o| o.request_source),
            elapsed,
            bytes,
        });
    }
    fn view(&mut self) -> &mut VecDeque<Entry> {
        self
    }
}

pub(crate) const MAX_RECORDS: usize = 512;

impl DnsRecorder {
    pub(crate) fn new(instance: String, flows: Weak<FlowStore>, recording: bool) -> Self {
        let trace = flows
            .upgrade()
            .map_or_else(Arc::default, |flows| Arc::clone(&flows.trace));
        trace.set(TraceMask::DNS_HISTORY, recording);
        Self {
            instance,
            trace,
            row_bytes: size_of::<Entry>(),
            flows,
            epoch: AtomicU64::new(0),
            inner: Mutex::new(Ring {
                entries: Box::new(VecDeque::new()),
                observers: Vec::new(),
                bytes: 0,
                sequence: 0,
                limit: MAX_RECORDS,
            }),
        }
    }

    pub(crate) fn view(&self) -> impl Deref<Target = VecDeque<Entry>> + '_ {
        MutexGuard::map(self.inner.lock(), |ring| ring.entries.view())
    }

    pub(crate) fn set_limit(&self, limit: usize) {
        let mut ring = self.inner.lock();
        ring.limit = limit;
        while ring.entries.len() > limit {
            ring.evict();
        }
    }

    pub(crate) fn set_recording(&self, recording: bool) {
        let mut ring = self.inner.lock();
        if self.trace.active(TraceMask::DNS_HISTORY) == recording {
            return;
        }
        self.epoch.fetch_add(1, Ordering::AcqRel);
        self.trace.set(TraceMask::DNS_HISTORY, recording);
        ring.publish(self, recording);
        if !recording {
            *ring.entries.view() = VecDeque::new();
            ring.bytes = 0;
        }
    }
}
