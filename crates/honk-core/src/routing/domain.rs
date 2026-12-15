use honk_ebpf_common::ROUTING_FACT_CAPACITY;
use honk_matcher::domain::{DomainMatcherDigest, DomainPattern, DomainSet, GeositeMatcher};
use std::{collections::HashMap, sync::Arc};

#[derive(Debug, thiserror::Error)]
#[error("routing.rules[{rule}]: more than {limit} domain predicates after deduplication")]
pub(crate) struct DomainLimit {
    pub(crate) rule: usize,
    pub(crate) limit: usize,
}

impl crate::DatapathProfile {
    pub(crate) fn domain_limit(self) -> usize {
        match self {
            Self::Daemon => ROUTING_FACT_CAPACITY,
            #[cfg(all(feature = "embedded", packet_datapath))]
            Self::EmbeddedBareTun => 4096,
        }
    }
}

/// Packet execution can outgrow the kernel ABI. Keep its common case inline and
/// share larger bitmaps between names, IP owners and packet readers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DomainFacts {
    Kernel(honk_ebpf_common::DomainRouting),
    Wide(Arc<[u32]>),
}

impl DomainFacts {
    pub(super) fn new(count: usize) -> Self {
        if count <= ROUTING_FACT_CAPACITY {
            Self::Kernel(Default::default())
        } else {
            Self::Wide(vec![0; count.div_ceil(32)].into())
        }
    }

    pub(crate) fn kernel(&self) -> Option<honk_ebpf_common::DomainRouting> {
        match self {
            Self::Kernel(row) => Some(*row),
            Self::Wide(_) => None,
        }
    }

    pub(crate) fn words(&self) -> &[u32] {
        match self {
            Self::Kernel(row) => &row.bitmap,
            Self::Wide(words) => words,
        }
    }

    pub(super) fn words_mut(&mut self) -> &mut [u32] {
        match self {
            Self::Kernel(row) => &mut row.bitmap,
            Self::Wide(words) => Arc::make_mut(words),
        }
    }

    pub(crate) fn union(&mut self, other: &Self) {
        // All contributions in one reverse index were built by the same snapshot.
        debug_assert_eq!(self.words().len(), other.words().len());
        for (dst, src) in self.words_mut().iter_mut().zip(other.words()) {
            *dst |= src;
        }
    }

    pub(crate) fn is_zero(&self) -> bool {
        self.words().iter().all(|&word| word == 0)
    }
}

/// First-seen order is part of the policy fingerprint and assigns bitmap positions.
#[derive(Debug)]
pub(super) struct DomainRegistry {
    limit: usize,
    pub(super) rule: usize,
    pub(super) keys: Vec<DomainMatcherDigest>,
    by_digest: HashMap<DomainMatcherDigest, u32>,
    pub(super) matchers: Vec<DomainSet>,
}

impl DomainRegistry {
    pub(super) fn new(profile: crate::DatapathProfile) -> Self {
        Self {
            limit: profile.domain_limit(),
            rule: 1,
            keys: Vec::new(),
            by_digest: HashMap::new(),
            matchers: Vec::new(),
        }
    }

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
        if self.matchers.len() >= self.limit {
            return Err(DomainLimit {
                rule: self.rule,
                limit: self.limit,
            }
            .into());
        }
        let id = self.matchers.len() as u32;
        self.keys.push(key);
        self.matchers.push(build());
        slot.insert(id);
        Ok(id)
    }
}
