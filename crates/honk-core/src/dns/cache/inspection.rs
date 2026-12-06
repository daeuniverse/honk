//! Frozen DNS cache views for management readers.

use std::time::Instant;

use super::{CacheKey, CacheSlot, CacheValue, DnsCacheService, lock};

#[derive(Debug, Clone)]
pub(crate) struct ExactCacheEntry {
    pub id: String,
    pub key: CacheKey,
    pub response: Option<bytes::Bytes>,
    pub expires_at: Instant,
    pub stale_until: Option<Instant>,
    pub negative: Option<u8>,
    pub cost: usize,
}

/// Whole-cache occupancy beside its effective bounds, unaffected by listing filters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct CacheUsage {
    pub entries: usize,
    pub entry_capacity: usize,
}

#[derive(Debug)]
pub(crate) struct CacheInspection {
    pub entries: Vec<ExactCacheEntry>,
    pub usage: CacheUsage,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("DNS cache snapshot exceeds its retained byte budget")]
pub(crate) struct CacheInspectionError;

impl DnsCacheService {
    /// The selector must not reenter the cache: publication and shard locks are held.
    ///
    /// Every shard stays locked until the listing and usage are both taken, so
    /// they describe one instant of the whole cache rather than per-shard reads.
    pub(crate) fn inspect_exact(
        &self,
        max_bytes: usize,
        now: Instant,
        mut select: impl FnMut(&CacheKey, Instant) -> bool,
    ) -> Result<CacheInspection, CacheInspectionError> {
        let _publication = lock(&self.publication);
        let shards: Vec<_> = self.shards.iter().map(lock).collect();
        let mut total = 0usize;
        let mut selected = Vec::new();
        let mut usage = CacheUsage::default();
        for shard in &shards {
            usage.entries += shard.len();
            usage.entry_capacity += shard.cap().get();
            for (slot, value) in shard.iter() {
                let CacheSlot::Exact(key) = slot else {
                    continue;
                };
                let negative = value
                    .negative
                    .filter(|entry| now < entry.expires_at || value.positive.is_none());
                let expires_at = negative.map_or_else(
                    || {
                        value
                            .positive
                            .as_ref()
                            .expect("retained cache slots contain an answer")
                            .expires_at
                    },
                    |entry| entry.expires_at,
                );
                if !select(key, expires_at) {
                    continue;
                }
                let cost = inspection_cost(key, value);
                total = total
                    .checked_add(cost)
                    .filter(|total| *total <= max_bytes)
                    .ok_or(CacheInspectionError)?;
                selected.push((key, value, negative, cost));
            }
        }
        let mut entries = Vec::with_capacity(selected.len());
        for (key, value, negative, cost) in selected {
            let (response, expires_at, stale_until, negative) = if let Some(entry) = negative {
                (None, entry.expires_at, None, Some(entry.rcode))
            } else if let Some(entry) = &value.positive {
                (
                    Some(entry.response.clone()),
                    entry.expires_at,
                    Some(entry.expires_at + super::storage::STALE_RETENTION),
                    None,
                )
            } else {
                unreachable!("retained cache slots contain an answer")
            };
            entries.push(ExactCacheEntry {
                id: self.incarnation_id(value.revision),
                key: key.clone(),
                response,
                expires_at,
                stale_until,
                negative,
                cost,
            });
        }
        Ok(CacheInspection { entries, usage })
    }
}

fn inspection_cost(key: &CacheKey, value: &CacheValue) -> usize {
    let scope = match key.scope() {
        crate::dns::planner::RequestScope::Upstream(tag) => tag.as_str().len(),
        crate::dns::planner::RequestScope::AsIs(_) => 0,
    };
    // Charge shared allocations in full; snapshots retain them after cache eviction.
    std::mem::size_of::<ExactCacheEntry>()
        .saturating_add(128 + 64)
        .saturating_add(key.wire_identity().len())
        .saturating_add(
            key.policy_id()
                .map_or(0, |policy| policy.canonical_bytes().len()),
        )
        .saturating_add(scope)
        .saturating_add(value.response_bytes())
}
