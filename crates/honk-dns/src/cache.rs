use crate::{
    outcome::FlightAnswer,
    policy::PolicyId,
    query::{IngressProfile, QueryContext},
    singleflight::SingleFlight,
};
use lru::LruCache;
use parking_lot::Mutex;
use std::{
    collections::hash_map::RandomState,
    hash::{BuildHasher, Hash, Hasher},
    net::SocketAddr,
    num::NonZeroUsize,
    sync::{Arc, LazyLock},
    time::Duration,
};
use tokio::time::Instant;

pub const MAX_CACHE_ENTRIES: usize = 100_000;
const CACHE_BYTES_PER_ENTRY: usize = 1024;
static HASHER: LazyLock<RandomState> = LazyLock::new(RandomState::new);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyIdentity {
    wire: Arc<[u8]>,
    ingress: IngressProfile,
    policy: PolicyId,
    hash: u64,
}

impl KeyIdentity {
    pub fn new(query: &QueryContext, policy: PolicyId) -> Self {
        let wire = query.canonical_wire_arc();
        let ingress = query.ingress();
        let hash = HASHER.hash_one((&wire, ingress, policy));
        Self {
            wire,
            ingress,
            policy,
            hash,
        }
    }

    pub fn canonical_wire(&self) -> &[u8] {
        &self.wire
    }

    pub fn ingress(&self) -> IngressProfile {
        self.ingress
    }

    pub fn policy(&self) -> PolicyId {
        self.policy
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheKey {
    pub identity: KeyIdentity,
    pub resolve_cache_id: u16,
    pub asis_dst: Option<SocketAddr>,
}

impl Hash for CacheKey {
    fn hash<H: Hasher>(&self, h: &mut H) {
        (self.identity.hash, self.resolve_cache_id, self.asis_dst).hash(h);
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub struct PublicationEpoch(u64, bool);

#[derive(Debug, Clone)]
pub struct CachedEntry {
    pub answer: FlightAnswer,
    pub positive_revision: u64,
    pub refresh_after: Instant,
}

#[derive(Debug, Clone)]
pub struct NegativeEntry {
    pub answer: FlightAnswer,
}

#[derive(Debug, Clone, Default)]
pub struct Slot {
    pub revision: u64,
    pub positive: Option<CachedEntry>,
    pub negative: Option<NegativeEntry>,
}

impl Slot {
    fn fresh(&self, now: Instant) -> Option<&FlightAnswer> {
        self.negative
            .as_ref()
            .map(|e| &e.answer)
            .filter(|a| a.fresh.expires_at > now)
            .or_else(|| {
                self.positive
                    .as_ref()
                    .map(|p| &p.answer)
                    .filter(|a| a.fresh.expires_at > now)
            })
    }

    fn bytes(&self) -> usize {
        self.positive
            .iter()
            .map(|p| p.answer.template.bytes().len())
            .chain(
                self.negative
                    .iter()
                    .map(|n| n.answer.template.bytes().len()),
            )
            .sum()
    }
}

pub enum CacheWrite {
    Positive(FlightAnswer),
    Negative(FlightAnswer),
    Clear,
}

struct CacheShard {
    lru: LruCache<CacheKey, Slot>,
    retained: usize,
}

impl CacheShard {
    fn remove(&mut self, key: &CacheKey) -> Option<Slot> {
        let slot = self.lru.pop(key)?;
        self.retained -= slot.bytes();
        Some(slot)
    }

    fn insert(&mut self, key: CacheKey, slot: Slot) {
        self.retained += slot.bytes();
        if let Some((_, old)) = self.lru.push(key, slot) {
            self.retained -= old.bytes();
        }
        let budget = (self.lru.cap().get() * CACHE_BYTES_PER_ENTRY).max(u16::MAX as usize);
        while self.retained > budget {
            self.retained -= self
                .lru
                .pop_lru()
                .expect("retained bytes belong to a slot")
                .1
                .bytes();
        }
    }
}

/// Synchronously enqueue the already-reserved row. The callback must not reenter the cache.
pub trait PositivePublication: Send + Sync {
    fn committed(&self, epoch: PublicationEpoch, key: &CacheKey, entry: &CachedEntry);
}

struct Publication {
    epoch: u64,
    policy: Option<PolicyId>,
    closed_by: Option<PublicationEpoch>,
    sink: Option<Box<dyn PositivePublication>>,
    revision: u64,
}

pub struct DnsCacheService {
    shards: Vec<Mutex<CacheShard>>,
    publication: Mutex<Publication>,
    pub flights: SingleFlight,
    nonce: u64,
}

impl DnsCacheService {
    pub fn new(capacity: usize, policy: Option<PolicyId>) -> Self {
        let cap = capacity.clamp(1, MAX_CACHE_ENTRIES);
        let n = cap.min(16);
        Self {
            shards: (0..n)
                .map(|i| {
                    Mutex::new(CacheShard {
                        lru: LruCache::new(
                            NonZeroUsize::new(cap / n + usize::from(i < cap % n)).unwrap(),
                        ),
                        retained: 0,
                    })
                })
                .collect(),
            publication: Mutex::new(Publication {
                epoch: 0,
                policy,
                closed_by: None,
                sink: None,
                revision: 0,
            }),
            flights: Default::default(),
            nonce: RandomState::new().hash_one(0u64),
        }
    }

    pub fn epoch(&self) -> PublicationEpoch {
        let state = self.publication.lock();
        PublicationEpoch(state.epoch, state.closed_by.is_none())
    }

    pub fn set_positive_publication(&self, sink: Option<Box<dyn PositivePublication>>) {
        self.publication.lock().sink = sink;
    }

    pub fn publish_policy(&self, policy: Option<PolicyId>) {
        let mut state = self.publication.lock();
        state.epoch = state
            .epoch
            .checked_add(1)
            .expect("DNS publication epoch exhausted");
        if state.policy != policy {
            self.remove_slots(|k, _| Some(k.identity.policy()) != policy);
            state.policy = policy;
        }
    }

    pub fn shard_index(&self, k: &CacheKey) -> usize {
        HASHER.hash_one(k) as usize % self.shards.len()
    }

    pub fn peek<R>(
        &self,
        k: &CacheKey,
        now: Instant,
        f: impl FnOnce(&FlightAnswer) -> R,
    ) -> Option<R> {
        self.shards[self.shard_index(k)]
            .lock()
            .lru
            .peek(k)?
            .fresh(now)
            .map(f)
    }

    pub fn lookup(&self, k: &CacheKey, now: Instant) -> Option<(FlightAnswer, Option<u64>)> {
        let mut shard = self.shards[self.shard_index(k)].lock();
        let slot = shard.lru.get(k)?;
        let answer = slot.fresh(now)?;
        let refresh = slot
            .positive
            .as_ref()
            .filter(|p| p.refresh_after <= now && p.answer.fresh.revision == answer.fresh.revision)
            .map(|p| p.positive_revision);
        Some((answer.clone(), refresh))
    }

    pub fn stale(&self, k: &CacheKey, now: Instant, retention: Duration) -> Option<FlightAnswer> {
        let shard = self.shards[self.shard_index(k)].lock();
        let p = &shard.lru.peek(k)?.positive.as_ref()?.answer;
        (p.fresh.expires_at <= now && now - p.fresh.expires_at < retention).then(|| p.clone())
    }

    /// The caller reserves its persistence command before entering; the callback enqueues synchronously under the publication fence.
    pub fn publish(
        &self,
        epoch: PublicationEpoch,
        k: &CacheKey,
        positive_revision: Option<u64>,
        write: CacheWrite,
        committed: impl FnOnce(u64),
    ) -> Option<u64> {
        self.commit(epoch, k, positive_revision, write, true, committed)
    }

    pub(crate) fn commit(
        &self,
        epoch: PublicationEpoch,
        k: &CacheKey,
        positive_revision: Option<u64>,
        write: CacheWrite,
        live: bool,
        committed: impl FnOnce(u64),
    ) -> Option<u64> {
        let mut state = self.publication.lock();
        self.commit_locked(
            &mut state,
            epoch,
            k,
            positive_revision,
            write,
            live,
            committed,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_locked(
        &self,
        state: &mut Publication,
        epoch: PublicationEpoch,
        k: &CacheKey,
        positive_revision: Option<u64>,
        write: CacheWrite,
        live: bool,
        committed: impl FnOnce(u64),
    ) -> Option<u64> {
        if state.closed_by.is_some()
            || !epoch.1
            || state.epoch != epoch.0
            || state.policy != Some(k.identity.policy)
        {
            return None;
        }
        let mut shard = self.shards[self.shard_index(k)].lock();
        if let Some(expected) = positive_revision
            && shard
                .lru
                .peek(k)
                .and_then(|s| s.positive.as_ref())
                .map(|p| p.positive_revision)
                != Some(expected)
        {
            return None;
        }
        if let CacheWrite::Positive(a) | CacheWrite::Negative(a) = &write
            && a.template.bytes().len() > usize::from(u16::MAX)
        {
            return None;
        }
        state.revision = state
            .revision
            .checked_add(1)
            .expect("DNS slot revision exhausted");
        let revision = state.revision;
        let prior = shard.remove(k);
        let notify = live && matches!(write, CacheWrite::Positive(_));
        let slot = match write {
            CacheWrite::Positive(mut a) => {
                a.fresh.revision = Some(revision);
                let now = Instant::now();
                let ttl = a.fresh.expires_at.saturating_duration_since(now);
                let lead = ttl.div_f64(10.).max(Duration::from_secs(1));
                let jitter = 900 + HASHER.hash_one((k, revision)) % 201;
                let refresh_after =
                    a.fresh.expires_at - lead.mul_f64(jitter as f64 / 1000.).min(ttl);
                Some(Slot {
                    revision,
                    positive: Some(CachedEntry {
                        answer: a,
                        positive_revision: revision,
                        refresh_after,
                    }),
                    negative: None,
                })
            }
            CacheWrite::Negative(mut a) => {
                a.fresh.revision = Some(revision);
                let replace = crate::response::response_rcode(a.template.bytes()) == Ok(3);
                Some(Slot {
                    revision,
                    positive: if replace {
                        None
                    } else {
                        prior.and_then(|s| s.positive)
                    },
                    negative: Some(NegativeEntry { answer: a }),
                })
            }
            CacheWrite::Clear => None,
        };
        if let Some(slot) = slot {
            shard.insert(k.clone(), slot);
            if notify
                && let Some(sink) = &state.sink
                && let Some(entry) = shard.lru.peek(k).and_then(|s| s.positive.as_ref())
            {
                sink.committed(epoch, k, entry);
            }
        }
        drop(shard);
        committed(revision);
        Some(revision)
    }

    pub fn restore_row(&self, epoch: PublicationEpoch, k: &CacheKey, answer: FlightAnswer) -> bool {
        self.restore_if_current(epoch, k.identity.policy(), || Some((k.clone(), answer)))
            == Some(true)
    }

    /// A replaced publication stops the scan before the caller decodes another SQLite row.
    pub fn restore_if_current(
        &self,
        epoch: PublicationEpoch,
        policy: PolicyId,
        decode: impl FnOnce() -> Option<(CacheKey, FlightAnswer)>,
    ) -> Option<bool> {
        let mut state = self.publication.lock();
        if state.closed_by.is_some()
            || !epoch.1
            || state.epoch != epoch.0
            || state.policy != Some(policy)
        {
            return None;
        }
        Some(decode().is_some_and(|(key, answer)| {
            answer.fresh.expires_at > Instant::now()
                && answer.template.identity() == key.identity.canonical_wire()
                && self
                    .commit_locked(
                        &mut state,
                        epoch,
                        &key,
                        None,
                        CacheWrite::Positive(answer),
                        false,
                        |_| {},
                    )
                    .is_some()
        }))
    }

    pub fn entry_id(&self, revision: u64) -> String {
        use sha2::{Digest, Sha256};
        let mut digest = Sha256::new();
        digest.update(self.nonce.to_be_bytes());
        digest.update(revision.to_be_bytes());
        let mut id = String::with_capacity(64);
        for byte in digest.finalize() {
            use std::fmt::Write as _;
            write!(id, "{byte:02x}").unwrap();
        }
        id
    }

    pub fn capacity(&self) -> usize {
        self.shards.iter().map(|s| s.lock().lru.cap().get()).sum()
    }

    pub fn visit_slots<E>(
        &self,
        mut visit: impl FnMut(&CacheKey, &Slot) -> Result<(), E>,
    ) -> Result<(), E> {
        let _fence = self.publication.lock();
        for shard in &self.shards {
            for (key, slot) in &shard.lock().lru {
                visit(key, slot)?;
            }
        }
        Ok(())
    }

    /// Freeze matching rows in one publication interval; pagination over the returned snapshot is independent of future writes.
    pub fn snapshot(
        &self,
        mut filter: impl FnMut(&CacheKey, &Slot) -> bool,
        limit: usize,
    ) -> Vec<(CacheKey, Slot)> {
        let _publication = self.publication.lock();
        let mut rows = Vec::new();
        for shard in &self.shards {
            let shard = shard.lock();
            rows.extend(
                shard
                    .lru
                    .iter()
                    .filter(|(k, s)| filter(k, s))
                    .take(limit - rows.len())
                    .map(|(k, s)| (k.clone(), s.clone())),
            );
            if rows.len() == limit {
                break;
            }
        }
        rows
    }

    /// A failed acknowledgement does not reopen the old epoch. A later barrier can resume publication explicitly.
    pub fn invalidate(
        &self,
        mut matches: impl FnMut(&CacheKey) -> bool,
        enqueue: impl FnOnce(PublicationEpoch),
    ) -> PublicationEpoch {
        self.invalidate_slots(|key, _| matches(key), enqueue)
    }

    pub fn invalidate_slots(
        &self,
        mut matches: impl FnMut(&CacheKey, &Slot) -> bool,
        enqueue: impl FnOnce(PublicationEpoch),
    ) -> PublicationEpoch {
        let mut s = self.publication.lock();
        s.epoch = s
            .epoch
            .checked_add(1)
            .expect("DNS publication epoch exhausted");
        let epoch = PublicationEpoch(s.epoch, true);
        s.closed_by = Some(epoch);
        self.remove_slots(&mut matches);
        enqueue(epoch);
        epoch
    }

    fn remove_slots(&self, mut matches: impl FnMut(&CacheKey, &Slot) -> bool) {
        for shard in &self.shards {
            let mut shard = shard.lock();
            let keys = shard
                .lru
                .iter()
                .filter(|(k, slot)| matches(k, slot))
                .map(|(k, _)| k.clone())
                .collect::<Vec<_>>();
            for k in keys {
                shard.remove(&k);
            }
        }
    }

    pub fn invalidate_name(
        &self,
        name: &str,
        qtype: Option<u16>,
        enqueue: impl FnOnce(PublicationEpoch),
    ) -> PublicationEpoch {
        self.invalidate(
            |k| {
                crate::wire::parse_dns_question(k.identity.canonical_wire()).is_some_and(
                    |(domain, ty)| {
                        domain.eq_ignore_ascii_case(name) && qtype.is_none_or(|q| q == ty)
                    },
                )
            },
            enqueue,
        )
    }

    pub fn acknowledge(&self, epoch: PublicationEpoch) -> bool {
        let mut s = self.publication.lock();
        if s.closed_by != Some(epoch) {
            return false;
        }
        s.closed_by = None;
        true
    }
}
