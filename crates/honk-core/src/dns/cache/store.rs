use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use super::{
    CacheKey, CacheSlot, CacheValue, CachedEntry, DnsCacheService, FreshCacheEntry,
    NegativeCacheHit, NegativeEntry, PublicationEpoch, lock,
};

static NEXT_REVISION: AtomicU64 = AtomicU64::new(1);

fn next_revision() -> u64 {
    NEXT_REVISION
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |revision| {
            revision.checked_add(1)
        })
        .expect("DNS cache revision exhausted")
}

pub(crate) enum ExactLookup {
    Negative {
        rcode: u8,
        expires_at: Instant,
        revision: u64,
    },
    Positive {
        entry: CachedEntry,
        revision: u64,
    },
    Miss,
}

impl DnsCacheService {
    #[inline]
    pub fn get(&self, key: &str) -> Option<CachedEntry> {
        self.get_at(key, Instant::now())
    }

    #[inline]
    pub(super) fn get_at(&self, key: &str, now: Instant) -> Option<CachedEntry> {
        self.get_slot(&CacheSlot::Legacy(key.to_owned()), now)
    }

    #[cfg(test)]
    pub(crate) fn get_exact(&self, key: &CacheKey) -> Option<CachedEntry> {
        self.get_slot(&CacheSlot::Exact(key.clone()), Instant::now())
    }

    pub(crate) fn lookup_exact(&self, key: &CacheKey, require_strict: bool) -> ExactLookup {
        let key = CacheSlot::Exact(key.clone());
        let index = self.shard_index(&key);
        let now = Instant::now();
        let mut shard = lock(&self.shards[index]);

        let (negative, clear_negative, positive) = match shard.get(&key) {
            Some(value) => {
                let (negative, clear_negative) = match value.negative.as_ref() {
                    Some(negative) if now <= negative.expires_at => (
                        Some((negative.rcode, negative.expires_at, value.revision)),
                        false,
                    ),
                    Some(_) => (None, true),
                    None => (None, false),
                };
                let positive = if negative.is_none() {
                    match value.positive.as_ref() {
                        Some(entry) if entry.is_stale_retention_exceeded() => (None, true),
                        Some(entry) if require_strict && !entry.strict_reusable => (None, false),
                        Some(entry) if !entry.is_expired() => (
                            Some(ExactLookup::Positive {
                                entry: entry.clone(),
                                revision: value.revision,
                            }),
                            false,
                        ),
                        Some(_) | None => (None, false),
                    }
                } else {
                    (None, false)
                };
                (negative, clear_negative, positive)
            }
            None => (None, false, (None, false)),
        };

        if clear_negative {
            shard.drop_negative(&key);
        }

        let result = if let Some((rcode, expires_at, revision)) = negative {
            ExactLookup::Negative {
                rcode,
                expires_at,
                revision,
            }
        } else {
            let (positive, clear_positive) = positive;
            if clear_positive {
                shard.drop_positive(&key);
            }
            positive.unwrap_or(ExactLookup::Miss)
        };

        match &result {
            ExactLookup::Negative { .. } => {
                self.counters.hits.fetch_add(1, Ordering::Relaxed);
                crate::stats::record_dns_event(crate::stats::DnsStatEvent::CacheHit);
                tracing::debug!(result = "negative_hit", "DNS cache lookup");
            }
            ExactLookup::Positive { .. } => {
                self.counters.hits.fetch_add(1, Ordering::Relaxed);
                crate::stats::record_dns_event(crate::stats::DnsStatEvent::CacheHit);
                tracing::debug!(result = "hit", "DNS cache lookup");
            }
            ExactLookup::Miss => {
                self.counters.misses.fetch_add(1, Ordering::Relaxed);
                crate::stats::record_dns_event(crate::stats::DnsStatEvent::CacheMiss);
                tracing::debug!(result = "miss", "DNS cache lookup");
            }
        }
        result
    }

    pub(crate) fn get_stale_exact(
        &self,
        key: &CacheKey,
        require_strict: bool,
    ) -> Option<(CachedEntry, u64)> {
        self.get_stale_slot(
            &CacheSlot::Exact(key.clone()),
            require_strict,
            Instant::now(),
        )
    }

    fn get_slot(&self, key: &CacheSlot, now: Instant) -> Option<CachedEntry> {
        let index = self.shard_index(key);
        let mut shard = lock(&self.shards[index]);
        let (result, clear_positive) = match shard.get(key) {
            Some(value) => match value.positive.as_ref() {
                Some(entry) if entry.is_stale_retention_exceeded_at(now) => (None, true),
                Some(entry) if !entry.is_expired_at(now) => (Some(entry.clone()), false),
                Some(_) | None => (None, false),
            },
            None => (None, false),
        };
        if clear_positive {
            shard.drop_positive(key);
        }
        if result.is_some() {
            self.counters.hits.fetch_add(1, Ordering::Relaxed);
            crate::stats::record_dns_event(crate::stats::DnsStatEvent::CacheHit);
            tracing::debug!(result = "hit", "DNS cache lookup");
        } else {
            self.counters.misses.fetch_add(1, Ordering::Relaxed);
            crate::stats::record_dns_event(crate::stats::DnsStatEvent::CacheMiss);
            tracing::debug!(result = "miss", "DNS cache lookup");
        }
        result
    }

    #[inline]
    pub fn get_stale(&self, key: &str) -> Option<CachedEntry> {
        self.get_stale_at(key, Instant::now())
    }

    #[inline]
    pub(super) fn get_stale_at(&self, key: &str, now: Instant) -> Option<CachedEntry> {
        self.get_stale_slot(&CacheSlot::Legacy(key.to_owned()), false, now)
            .map(|(entry, _)| entry)
    }

    fn get_stale_slot(
        &self,
        key: &CacheSlot,
        require_strict: bool,
        now: Instant,
    ) -> Option<(CachedEntry, u64)> {
        let index = self.shard_index(key);
        let mut shard = lock(&self.shards[index]);
        let result = shard.get(key).and_then(|value| {
            value
                .positive
                .as_ref()
                .filter(|entry| !require_strict || entry.strict_reusable)
                .filter(|entry| {
                    entry.is_expired_at(now) && !entry.is_stale_retention_exceeded_at(now)
                })
                .map(|entry| (entry.clone(), value.revision))
        });
        if result.is_some() {
            self.counters.stale.fetch_add(1, Ordering::Relaxed);
            crate::stats::record_dns_event(crate::stats::DnsStatEvent::CacheStale);
            tracing::debug!(result = "stale", "DNS cache lookup");
        }
        result
    }

    #[inline]
    pub fn put(&self, key: String, response: Vec<u8>, min_ttl: u32) {
        self.put_at(key, response, min_ttl, Instant::now());
    }

    #[inline]
    pub(super) fn put_at(&self, key: String, response: Vec<u8>, min_ttl: u32, now: Instant) {
        let publication = lock(&self.publication);
        if !publication.accepting {
            return;
        }
        let _ = self.put_slot(
            CacheSlot::Legacy(key),
            response.into(),
            min_ttl,
            true,
            None,
            now,
        );
    }

    #[cfg(test)]
    /// Publish a positive answer. `refreshing` is the slot revision a background
    /// refresh started from; `None` publishes unconditionally.
    pub(crate) fn put_exact(
        &self,
        key: CacheKey,
        response: Vec<u8>,
        min_ttl: u32,
        refreshing: Option<u64>,
    ) {
        let publication = lock(&self.publication);
        if publication.accepting {
            let _ = self.publish_exact(key, response, min_ttl, refreshing);
        }
    }

    fn publish_exact(
        &self,
        key: CacheKey,
        response: Vec<u8>,
        min_ttl: u32,
        refreshing: Option<u64>,
    ) -> Option<FreshCacheEntry> {
        let ttl = min_ttl.max(1);
        let response = bytes::Bytes::from(response);
        let retained = self.put_slot(
            CacheSlot::Exact(key.clone()),
            response.clone(),
            ttl,
            true,
            refreshing,
            Instant::now(),
        );
        if retained.is_some()
            && let Some(persister) = lock(&self.persister).clone()
        {
            persister.save(
                key,
                response,
                crate::dns::persist::unix_now() + u64::from(ttl),
            );
        }
        retained
    }

    pub(crate) fn put_exact_if_current(
        &self,
        epoch: PublicationEpoch,
        key: CacheKey,
        response: Vec<u8>,
        min_ttl: u32,
        refreshing: Option<u64>,
    ) -> Option<FreshCacheEntry> {
        let publication = lock(&self.publication);
        if !publication.accepting || publication.epoch != epoch.0 {
            return None;
        }
        self.publish_exact(key, response, min_ttl, refreshing)
    }

    pub(crate) fn restore_row(
        &self,
        epoch: PublicationEpoch,
        policy: Option<&crate::dns::policy::PolicyId>,
        decode: impl FnOnce() -> Option<(CacheKey, Vec<u8>, u32)>,
    ) -> Option<bool> {
        let publication = lock(&self.publication);
        if !publication.accepting
            || publication.epoch != epoch.0
            || publication.policy.as_ref().map(Option::as_ref) != Some(policy)
        {
            return None;
        }
        Some(decode().is_some_and(|(key, response, ttl)| {
            self.put_slot(
                CacheSlot::Exact(key),
                response.into(),
                ttl,
                false,
                None,
                Instant::now(),
            )
            .is_some()
        }))
    }

    fn put_slot(
        &self,
        key: CacheSlot,
        response: bytes::Bytes,
        min_ttl: u32,
        strict_reusable: bool,
        refreshing: Option<u64>,
        now: Instant,
    ) -> Option<FreshCacheEntry> {
        if response.len() > super::service::MAX_ANSWER_BYTES
            || crate::dns::response::is_truncated(&response)
        {
            return None;
        }
        let clamped_ttl = min_ttl.max(1);
        let ttl = Duration::from_secs(u64::from(clamped_ttl));
        let expires_at = now + ttl;
        // Projection follows Tokio time, which can advance independently in tests.
        let projection_expires_at = tokio::time::Instant::now() + ttl;
        let index = self.shard_index(&key);
        let mut shard = lock(&self.shards[index]);
        if refreshing.is_some_and(|revision| {
            !shard
                .peek(&key)
                .is_some_and(|value| value.revision == revision && value.positive.is_some())
        }) {
            return None;
        }
        let fresh = FreshCacheEntry {
            revision: next_revision(),
            expires_at: projection_expires_at,
        };
        let entry = CachedEntry {
            response,
            expires_at,
            min_ttl: clamped_ttl,
            strict_reusable,
            fresh,
        };
        shard.put(key, CacheValue::positive(entry, fresh.revision));
        Some(fresh)
    }

    #[cfg(test)]
    pub(crate) fn insert_expired_for_test(&self, key: String, response: Vec<u8>, min_ttl: u32) {
        let key = CacheSlot::Legacy(key);
        let index = self.shard_index(&key);
        let mut shard = lock(&self.shards[index]);
        let revision = next_revision();
        shard.put(
            key,
            CacheValue::positive(
                CachedEntry {
                    response: response.into(),
                    expires_at: Instant::now() - Duration::from_secs(1),
                    min_ttl,
                    strict_reusable: true,
                    fresh: FreshCacheEntry {
                        revision,
                        expires_at: tokio::time::Instant::now() - Duration::from_secs(1),
                    },
                },
                revision,
            ),
        );
    }

    #[cfg(test)]
    pub(crate) fn insert_expired_exact_for_test(
        &self,
        key: CacheKey,
        response: Vec<u8>,
        min_ttl: u32,
    ) {
        let key = CacheSlot::Exact(key);
        let index = self.shard_index(&key);
        let mut shard = lock(&self.shards[index]);
        let revision = next_revision();
        shard.put(
            key,
            CacheValue::positive(
                CachedEntry {
                    response: response.into(),
                    expires_at: Instant::now() - Duration::from_secs(1),
                    min_ttl,
                    strict_reusable: true,
                    fresh: FreshCacheEntry {
                        revision,
                        expires_at: tokio::time::Instant::now() - Duration::from_secs(1),
                    },
                },
                revision,
            ),
        );
    }
    #[cfg(test)]
    pub(crate) fn expire_positive_exact_for_test(&self, key: &CacheKey) {
        let key = CacheSlot::Exact(key.clone());
        let index = self.shard_index(&key);
        *lock(&self.shards[index])
            .positive_expiry_mut(&key)
            .expect("positive cache fixture") = Instant::now() - Duration::from_secs(1);
    }

    #[cfg(test)]
    pub(crate) fn insert_expired_negative_exact_for_test(&self, key: CacheKey, rcode: u8) {
        let key = CacheSlot::Exact(key);
        let index = self.shard_index(&key);
        let negative = NegativeEntry {
            expires_at: Instant::now() - Duration::from_secs(1),
            rcode,
        };
        let mut shard = lock(&self.shards[index]);
        let revision = shard
            .peek(&key)
            .map_or_else(next_revision, |value| value.revision);
        shard.put_negative(key, negative, revision);
    }

    #[cfg(test)]
    pub(crate) fn insert_beyond_stale_retention_for_test(
        &self,
        key: String,
        response: Vec<u8>,
        min_ttl: u32,
    ) {
        let key = CacheSlot::Legacy(key);
        let index = self.shard_index(&key);
        let mut shard = lock(&self.shards[index]);
        let revision = next_revision();
        shard.put(
            key,
            CacheValue::positive(
                CachedEntry {
                    response: response.into(),
                    expires_at: Instant::now()
                        - super::storage::STALE_RETENTION
                        - Duration::from_secs(1),
                    min_ttl,
                    strict_reusable: true,
                    fresh: FreshCacheEntry {
                        revision,
                        expires_at: tokio::time::Instant::now() - Duration::from_secs(1),
                    },
                },
                revision,
            ),
        );
    }

    pub fn put_negative(&self, key: String, ttl: u32, rcode: u8) {
        let publication = lock(&self.publication);
        if !publication.accepting {
            return;
        }
        let key = CacheSlot::Legacy(key);
        let index = self.shard_index(&key);
        let mut shard = lock(&self.shards[index]);
        let revision = next_revision();
        shard.put(
            key,
            CacheValue::negative(negative_entry(ttl, rcode), revision),
        );
    }

    #[cfg(test)]
    pub(crate) fn put_negative_exact(&self, key: CacheKey, ttl: u32, rcode: u8) {
        let publication = lock(&self.publication);
        if publication.accepting {
            let _ = self.merge_negative_slot(CacheSlot::Exact(key), ttl, rcode, None);
        }
    }

    fn merge_negative_slot(
        &self,
        key: CacheSlot,
        ttl: u32,
        rcode: u8,
        refreshing: Option<u64>,
    ) -> Option<u64> {
        let negative = negative_entry(ttl, rcode);
        let index = self.shard_index(&key);
        let mut shard = lock(&self.shards[index]);
        if refreshing.is_some_and(|revision| {
            !shard
                .peek(&key)
                .is_some_and(|value| value.revision == revision && value.positive.is_some())
        }) {
            return None;
        }
        if refreshing.is_some() && rcode == 3 {
            shard.drop_positive(&key);
        }
        let revision = next_revision();
        shard.put_negative(key, negative, revision);
        Some(revision)
    }

    pub(crate) fn put_negative_if_current(
        &self,
        epoch: PublicationEpoch,
        key: CacheKey,
        ttl: u32,
        rcode: u8,
        refreshing: Option<u64>,
    ) -> Option<u64> {
        let publication = lock(&self.publication);
        if !publication.accepting || publication.epoch != epoch.0 {
            return None;
        }
        self.merge_negative_slot(CacheSlot::Exact(key), ttl, rcode, refreshing)
    }

    /// Publish an empty replacement, retaining the refresh owner's revision fence.
    pub(crate) fn supersede_exact_if_current(
        &self,
        epoch: PublicationEpoch,
        key: CacheKey,
        refreshing: Option<u64>,
    ) {
        let publication = lock(&self.publication);
        if !publication.accepting || publication.epoch != epoch.0 {
            return;
        }
        let key = CacheSlot::Exact(key);
        let index = self.shard_index(&key);
        let mut shard = lock(&self.shards[index]);
        if refreshing.is_some_and(|revision| {
            !shard
                .peek(&key)
                .is_some_and(|value| value.revision == revision && value.positive.is_some())
        }) {
            return;
        }
        shard.pop(&key);
    }

    pub fn negative_rcode(&self, key: &str) -> Option<u8> {
        self.negative_hit(key).map(|hit| hit.rcode)
    }

    pub fn negative_hit(&self, key: &str) -> Option<NegativeCacheHit> {
        self.negative_hit_slot(&CacheSlot::Legacy(key.to_owned()))
    }

    #[cfg(test)]
    pub(crate) fn negative_hit_exact(&self, key: &CacheKey) -> Option<NegativeCacheHit> {
        self.negative_hit_slot(&CacheSlot::Exact(key.clone()))
    }

    fn negative_hit_slot(&self, key: &CacheSlot) -> Option<NegativeCacheHit> {
        let index = self.shard_index(key);
        let now = Instant::now();
        let mut shard = lock(&self.shards[index]);
        let (result, clear_negative) = match shard.peek(key) {
            Some(value) => match value.negative.as_ref() {
                Some(negative) => match negative.expires_at.checked_duration_since(now) {
                    Some(remaining) => {
                        let rounded_secs = remaining
                            .as_secs()
                            .saturating_add(u64::from(remaining.subsec_nanos() > 0));
                        (
                            Some(NegativeCacheHit {
                                rcode: negative.rcode,
                                remaining_ttl: Duration::from_secs(rounded_secs),
                            }),
                            false,
                        )
                    }
                    None => (None, true),
                },
                None => (None, false),
            },
            None => (None, false),
        };
        if clear_negative {
            shard.drop_negative(key);
        }
        if result.is_some() {
            self.counters.hits.fetch_add(1, Ordering::Relaxed);
            crate::stats::record_dns_event(crate::stats::DnsStatEvent::CacheHit);
            tracing::debug!(result = "negative_hit", "DNS cache lookup");
        }
        result
    }
}

fn negative_entry(ttl: u32, rcode: u8) -> NegativeEntry {
    NegativeEntry {
        expires_at: Instant::now() + Duration::from_secs(u64::from(ttl.clamp(1, 300))),
        rcode,
    }
}
