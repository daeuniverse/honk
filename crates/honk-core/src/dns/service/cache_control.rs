use super::DnsService;
use crate::dns::persist::{DnsCachePersister, PersistInvalidation, question_matches};
use honk_dns::cache::{CacheKey, DnsCacheService, PublicationEpoch};
use std::cell::Cell;
use std::sync::{Arc, Weak};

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

#[derive(Default)]
pub(crate) struct CacheControl {
    mutation: tokio::sync::Mutex<()>,
    persister: parking_lot::Mutex<Option<DnsCachePersister>>,
}

pub(crate) struct Fence(Weak<DnsCacheService>, PublicationEpoch);

impl Fence {
    pub(crate) fn new(cache: &Arc<DnsCacheService>, epoch: PublicationEpoch) -> Arc<Self> {
        Arc::new(Self(Arc::downgrade(cache), epoch))
    }

    pub(crate) fn acknowledge(&self) {
        if let Some(cache) = self.0.upgrade() {
            cache.acknowledge(self.1);
        }
    }
}

impl Drop for Fence {
    fn drop(&mut self) {
        self.acknowledge();
    }
}

impl DnsService {
    pub(crate) fn set_persister(&self, writer: Option<DnsCachePersister>) {
        self.cache()
            .set_positive_publication(writer.clone().map(|p| Box::new(p) as _));
        *self.controls.persister.lock() = writer;
    }

    pub(crate) fn persistence(&self) -> Option<DnsCachePersister> {
        self.controls.persister.lock().clone()
    }

    pub(crate) async fn invalidate_cache(
        &self,
        selection: CacheInvalidation<'_>,
    ) -> anyhow::Result<CacheMutation> {
        let _mutation = self.controls.mutation.lock().await;
        let writer = self.persistence();
        let reserved = match &writer {
            Some(w) => Some(w.reserve_invalidation().await?),
            None => None,
        };
        let resources = self.resources();
        if matches!(selection, CacheInvalidation::All) {
            resources.pool.invalidate();
            honk_outbound::tls::invalidate_ech_cache();
        }
        let cache = &resources.cache;
        self.flush_generation
            .send_modify(|generation| *generation = generation.saturating_add(1));
        let exact = Cell::<Option<CacheKey>>::new(None);
        let mut pending = None;
        let mut deleted = 0;
        let epoch = cache.invalidate_slots(
            |k, s| {
                let hit = match &selection {
                    CacheInvalidation::All => true,
                    CacheInvalidation::Name { name, types } => {
                        question_matches(k.identity.canonical_wire(), name, types)
                    }
                    CacheInvalidation::Id(id) if cache.entry_id(s.revision) == *id => {
                        exact.set(Some(k.clone()));
                        true
                    }
                    _ => false,
                };
                deleted += usize::from(hit);
                hit
            },
            |epoch| {
                pending = reserved.map(|r| {
                    let fence = Fence::new(cache, epoch);
                    let selection = match &selection {
                        CacheInvalidation::All => PersistInvalidation::All,
                        CacheInvalidation::Name { name, types } => PersistInvalidation::Name {
                            name: name.clone(),
                            types: types.clone(),
                        },
                        CacheInvalidation::Id(_) => {
                            PersistInvalidation::Keys(exact.take().into_iter().collect())
                        }
                    };
                    (fence.clone(), r.send(selection, Some(fence)))
                });
            },
        );
        if let Some((caller_fence, done)) = pending {
            drop(caller_fence);
            done.await?;
        } else {
            cache.acknowledge(epoch);
        }
        Ok(CacheMutation {
            deleted,
            persistent: writer.is_some(),
        })
    }
}
