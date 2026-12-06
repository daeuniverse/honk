use super::*;
use parking_lot::MutexGuard;
use std::ops::Deref;

use crate::dns::outcome::RouteSource;
use std::collections::VecDeque;

pub(crate) struct Entry {
    pub(crate) sequence: u64,
    pub(crate) observed_at: SystemTime,
    pub(crate) source: Option<SocketAddr>,
    pub(crate) question: DnsQuestion,
    pub(crate) qtype: u16,
    pub(crate) query: Box<[u8]>,
    pub(crate) response: Box<[u8]>,
    pub(crate) ingress: IngressProfile,
    pub(crate) cached: bool,
    pub(crate) upstream: Option<Box<str>>,
    pub(crate) route: RouteSource,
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
    #[allow(clippy::too_many_arguments)]
    fn push(
        &mut self,
        sequence: u64,
        observed_at: SystemTime,
        source: Option<SocketAddr>,
        question: DnsQuestion,
        qtype: u16,
        query: &[u8],
        response: &[u8],
        ingress: IngressProfile,
        outcome: Option<&DnsOutcome>,
        elapsed: Duration,
        bytes: usize,
    ) {
        let cached = outcome.is_some_and(DnsOutcome::is_cached);
        self.push_back(Entry {
            sequence,
            observed_at,
            source,
            question,
            qtype,
            query: query.into(),
            response: response.into(),
            ingress,
            cached,
            upstream: outcome
                .filter(|_| !cached)
                .and_then(DnsOutcome::final_upstream)
                .map(Into::into),
            route: outcome.map_or(RouteSource::Default, |o| o.request_source),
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
            flows,
            row_bytes: size_of::<Entry>(),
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
