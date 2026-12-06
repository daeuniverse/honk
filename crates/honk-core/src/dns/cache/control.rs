use std::sync::Arc;

use sha2::{Digest, Sha256};

use super::{CacheKey, CacheSlot};
use super::{DnsCacheService, lock};
use crate::dns::persist::{PersistControlError, PersistInvalidation};
use crate::dns::query::QueryContext;

#[derive(Debug, Clone)]
pub(crate) enum CacheInvalidation<'a> {
    All,
    Id(&'a str),
    Name { name: String, types: Vec<u16> },
}

impl<'a> From<&'a str> for CacheInvalidation<'a> {
    fn from(id: &'a str) -> Self {
        Self::Id(id)
    }
}

impl From<(String, Vec<u16>)> for CacheInvalidation<'_> {
    fn from((name, types): (String, Vec<u16>)) -> Self {
        Self::Name { name, types }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CacheMutation {
    pub deleted: usize,
    pub persistent: bool,
}

struct PublicationFence<'a>(&'a DnsCacheService);

impl Drop for PublicationFence<'_> {
    fn drop(&mut self) {
        let mut publication = lock(&self.0.publication);
        publication.epoch = publication
            .epoch
            .checked_add(1)
            .expect("DNS cache epoch exhausted");
        publication.accepting = true;
    }
}

impl DnsCacheService {
    pub(super) fn incarnation_id(&self, revision: u64) -> String {
        let mut digest = Sha256::new();
        digest.update(self.identity_nonce.as_bytes());
        digest.update(revision.to_be_bytes());
        crate::configuration::encode_digest(&digest.finalize())
    }

    #[cfg(test)]
    pub(crate) fn entry_id(&self, key: &CacheKey) -> Option<String> {
        let slot = CacheSlot::Exact(key.clone());
        let shard = lock(&self.shards[self.shard_index(&slot)]);
        shard
            .peek(&slot)
            .map(|value| self.incarnation_id(value.revision))
    }

    pub(crate) fn entry_id_for_revision(&self, key: &CacheKey, revision: u64) -> Option<String> {
        let slot = CacheSlot::Exact(key.clone());
        let shard = lock(&self.shards[self.shard_index(&slot)]);
        shard
            .peek(&slot)
            .filter(|value| value.revision == revision)
            .map(|_| self.incarnation_id(revision))
    }
    pub(crate) async fn invalidate(
        self: &Arc<Self>,
        selection: CacheInvalidation<'_>,
    ) -> Result<CacheMutation, PersistControlError> {
        // Reserve before touching memory: cancellation cannot leave an unqueued deletion.
        let _mutation = self.mutation.lock().await;
        let persister = self.persistence();
        let reserved = match &persister {
            Some(persister) => Some(persister.reserve_invalidation().await?),
            None => None,
        };
        let fence;
        let pending;
        let mut deleted = 0usize;
        {
            let mut publication = lock(&self.publication);
            publication.epoch = publication
                .epoch
                .checked_add(1)
                .expect("DNS cache epoch exhausted");
            publication.accepting = false;
            fence = PublicationFence(self);
            let mut exact_keys = Vec::new();
            for shard in &self.shards {
                let mut shard = lock(shard);
                if matches!(selection, CacheInvalidation::All) {
                    {
                        deleted += shard.len();
                    }
                    shard.clear();
                    continue;
                }
                {
                    let selected: Vec<_> = shard
                        .iter()
                        .filter(|(slot, value)| match &selection {
                            CacheInvalidation::All => true,
                            CacheInvalidation::Id(id) => {
                                matches!(slot, CacheSlot::Exact(_))
                                    && self.incarnation_id(value.revision) == *id
                            }
                            CacheInvalidation::Name { name, types } => match slot {
                                CacheSlot::Exact(key) => {
                                    question_matches(key.wire_identity(), name, types)
                                }
                                CacheSlot::Legacy(key) => legacy_matches(key, name, types),
                            },
                        })
                        .map(|(slot, _)| slot.clone())
                        .collect();
                    for slot in selected {
                        if let CacheSlot::Exact(key) = &slot
                            && matches!(selection, CacheInvalidation::Id(_))
                        {
                            exact_keys.push(key.clone());
                        }
                        if shard.pop(&slot).is_some() {
                            deleted += 1;
                        }
                    }
                }
            }
            let target = match selection {
                CacheInvalidation::All => PersistInvalidation::All,
                CacheInvalidation::Id(_) => PersistInvalidation::Keys(exact_keys),
                CacheInvalidation::Name { name, types } => {
                    PersistInvalidation::Name { name, types }
                }
            };
            // This synchronous enqueue precedes reopening publication even if the waiter drops.
            pending = reserved.map(|reserved| reserved.send(target));
        }
        if let Some(pending) = pending {
            pending.complete().await?;
        }
        drop(fence);
        Ok(CacheMutation {
            deleted,
            persistent: persister.is_some(),
        })
    }
}

pub(crate) fn question_matches(wire: &[u8], name: &str, types: &[u16]) -> bool {
    let Ok(query) = QueryContext::parse(wire) else {
        return false;
    };
    let name = name
        .strip_suffix('.')
        .filter(|name| !name.is_empty())
        .unwrap_or(name);
    query
        .qname()
        .and_then(|name| name.to_domain_name())
        .is_some_and(|candidate| candidate.eq_ignore_ascii_case(name))
        && query
            .qtype()
            .is_some_and(|kind| types.is_empty() || types.contains(&kind.get()))
}

pub(crate) fn legacy_matches(key: &str, name: &str, types: &[u16]) -> bool {
    key.rsplit_once(':').is_some_and(|(candidate, kind)| {
        candidate
            .trim_end_matches('.')
            .eq_ignore_ascii_case(name.trim_end_matches('.'))
            && kind
                .parse::<u16>()
                .is_ok_and(|kind| types.is_empty() || types.contains(&kind))
    })
}
