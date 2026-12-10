use honk_ebpf_common::ROUTING_FACT_CAPACITY;
use honk_matcher::domain::{DomainMatcherDigest, DomainPattern, DomainSet, GeositeMatcher};
use std::{collections::HashMap, sync::Arc};

/// First-seen order is part of the policy fingerprint and assigns bitmap positions.
#[derive(Debug, Default)]
pub(super) struct DomainRegistry {
    pub(super) keys: Vec<DomainMatcherDigest>,
    by_digest: HashMap<DomainMatcherDigest, u32>,
    pub(super) matchers: Vec<DomainSet>,
}

impl DomainRegistry {
    pub(super) fn intern_single(
        &mut self,
        digest: DomainMatcherDigest,
        matcher: Arc<GeositeMatcher>,
    ) -> anyhow::Result<u32> {
        self.insert(digest, || DomainSet(vec![DomainPattern::Geosite(matcher)]))
    }

    pub(super) fn intern(
        &mut self,
        (digest, matcher): (DomainMatcherDigest, DomainSet),
    ) -> anyhow::Result<u32> {
        self.insert(digest, || matcher)
    }

    fn insert(
        &mut self,
        key: DomainMatcherDigest,
        build: impl FnOnce() -> DomainSet,
    ) -> anyhow::Result<u32> {
        let slot = match self.by_digest.entry(key) {
            std::collections::hash_map::Entry::Occupied(slot) => return Ok(*slot.get()),
            std::collections::hash_map::Entry::Vacant(slot) => slot,
        };
        anyhow::ensure!(
            self.matchers.len() < ROUTING_FACT_CAPACITY,
            "routing policy has more than {ROUTING_FACT_CAPACITY} domain predicates"
        );
        let id = self.matchers.len() as u32;
        self.keys.push(key);
        self.matchers.push(build());
        slot.insert(id);
        Ok(id)
    }
}
