use super::DnsService;
use crate::dns::persist::{DnsCachePersister, PersistInvalidation, question_matches};
use honk_dns::cache::{CacheKey, DnsCacheService, PublicationEpoch};
use std::cell::Cell;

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

struct Fence<'a>(&'a DnsCacheService, PublicationEpoch);

impl Drop for Fence<'_> {
    fn drop(&mut self) {
        self.0.acknowledge(self.1);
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
        let cache = self.cache();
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
            |_| {
                pending = reserved.map(|r| {
                    r.send(match &selection {
                        CacheInvalidation::All => PersistInvalidation::All,
                        CacheInvalidation::Name { name, types } => PersistInvalidation::Name {
                            name: name.clone(),
                            types: types.clone(),
                        },
                        CacheInvalidation::Id(_) => {
                            PersistInvalidation::Keys(exact.take().into_iter().collect())
                        }
                    })
                });
            },
        );
        let _fence = Fence(&cache, epoch);
        if let Some(p) = pending {
            p.complete().await?;
        }
        Ok(CacheMutation {
            deleted,
            persistent: writer.is_some(),
        })
    }
}
