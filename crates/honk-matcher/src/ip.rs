use std::hash::BuildHasher as _;
use std::net::IpAddr;
use std::sync::Arc;

use ipnet::IpNet;

use crate::{
    domain::{DomainMatcherDigest, GeositeMatcher, lowercase},
    geo::GeoAssets,
    lpm::BinaryLpmTrie,
};

/// Immutable IP matcher retaining the source nets for compiler lowering and a trie for lookup.
#[derive(Debug, Clone)]
pub struct IpMatcher {
    nets: Vec<IpNet>,
    trie: Arc<BinaryLpmTrie>,
}

impl IpMatcher {
    pub fn new(nets: Vec<IpNet>) -> Self {
        let trie = Arc::new(BinaryLpmTrie::from_nets(&nets));
        Self { nets, trie }
    }

    pub fn nets(&self) -> &[IpNet] {
        &self.nets
    }

    pub fn matches(&self, ip: &IpAddr) -> bool {
        self.trie.matches(ip)
    }

    pub fn trie(&self) -> &Arc<BinaryLpmTrie> {
        &self.trie
    }
}

/// Hands out one matcher per exact ordered network list. Equal lists build
/// identical tries, so any holder's matcher is interchangeable.
#[derive(Default)]
pub struct SharedMatchers {
    hasher: std::hash::RandomState,
    /// Buckets by list hash: the interned lists stay in their matchers.
    ip: std::collections::HashMap<u64, Vec<Arc<IpMatcher>>>,
    /// Keyed by selector name, which pins content only within one build's
    /// assets, so these are never offered across builds.
    geosite: std::collections::HashMap<String, CachedGeosite>,
}

struct CachedGeosite {
    matcher: Arc<GeositeMatcher>,
    empty: bool,
    digest: Option<DomainMatcherDigest>,
}

impl SharedMatchers {
    pub fn ip(&mut self, nets: Vec<IpNet>) -> Arc<IpMatcher> {
        let known = self
            .ip
            .entry(self.hasher.hash_one(nets.as_slice()))
            .or_default();
        if let Some(matcher) = known.iter().find(|matcher| matcher.nets() == nets) {
            return Arc::clone(matcher);
        }
        let matcher = Arc::new(IpMatcher::new(nets));
        known.push(Arc::clone(&matcher));
        matcher
    }

    pub fn geosite(&mut self, code: &str, assets: &GeoAssets) -> Arc<GeositeMatcher> {
        self.normalized_geosite(&lowercase(code.trim()), assets)
    }

    pub(crate) fn normalized_geosite(
        &mut self,
        code: &str,
        assets: &GeoAssets,
    ) -> Arc<GeositeMatcher> {
        self.with_geosite(code, assets, 1, |cached| Arc::clone(&cached.matcher))
    }

    pub fn single_geosite(
        &mut self,
        codes: &[String],
        assets: &GeoAssets,
    ) -> Option<(DomainMatcherDigest, Arc<GeositeMatcher>)> {
        let (first, rest) = codes.split_first()?;
        let code = lowercase(first.trim());
        if !rest.iter().all(|other| lowercase(other.trim()) == code) {
            return None;
        }
        Some(self.with_geosite(&code, assets, codes.len(), |cached| {
            let digest = *cached
                .digest
                .get_or_insert_with(|| DomainMatcherDigest::geosite(assets.geosite_entries(&code)));
            (digest, Arc::clone(&cached.matcher))
        }))
    }

    fn with_geosite<T>(
        &mut self,
        code: &str,
        assets: &GeoAssets,
        uses: usize,
        visit: impl FnOnce(&mut CachedGeosite) -> T,
    ) -> T {
        let cached = if let Some(hit) = self.geosite.get_mut(code) {
            hit
        } else {
            let mut entries = assets.geosite_entries(code).peekable();
            let empty = entries.peek().is_none();
            self.geosite
                .entry(code.to_owned())
                .or_insert_with(|| CachedGeosite {
                    matcher: Arc::new(GeositeMatcher::build(entries)),
                    empty,
                    digest: None,
                })
        };
        if cached.empty {
            for _ in 0..uses {
                assets.report_empty_geosite(code);
            }
        }
        visit(cached)
    }

    /// DNS address matching needs only the trie; the nets stay in this build-local registry.
    pub fn trie(&mut self, nets: Vec<IpNet>) -> Arc<BinaryLpmTrie> {
        Arc::clone(self.ip(nets).trie())
    }

    /// Offers live matchers so a rebuild keeps them for unchanged network lists.
    pub fn offer<'a>(&mut self, matchers: impl IntoIterator<Item = &'a Arc<IpMatcher>>) {
        for matcher in matchers {
            let known = self
                .ip
                .entry(self.hasher.hash_one(matcher.nets()))
                .or_default();
            if !known.iter().any(|known| known.nets() == matcher.nets()) {
                known.push(Arc::clone(matcher));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_matchers_intern_exact_ordered_lists_among_many_distinct_ones() {
        let list = |index: u32| -> Vec<IpNet> {
            vec![
                IpNet::new(
                    IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + index)),
                    32,
                )
                .unwrap(),
                "192.0.2.0/24".parse().unwrap(),
            ]
        };
        let mut shared = SharedMatchers::default();
        let first: Vec<_> = (0..20_000).map(|index| shared.ip(list(index))).collect();
        for index in [0, 1, 9_999, 19_999] {
            assert!(Arc::ptr_eq(&first[index as usize], &shared.ip(list(index))));
        }
        let mut reversed = list(0);
        reversed.reverse();
        assert!(!Arc::ptr_eq(&first[0], &shared.ip(reversed)));

        let mut rebuilt = SharedMatchers::default();
        rebuilt.offer(&first);
        assert!(Arc::ptr_eq(&first[7], &rebuilt.ip(list(7))));
    }

    #[test]
    fn hash_collision_does_not_alias_reordered_networks() {
        let nets: Vec<IpNet> = ["192.0.2.0/24", "2001:db8::/32"]
            .map(|net| net.parse().unwrap())
            .into();
        let mut shared = SharedMatchers::default();
        let original = shared.ip(nets.clone());
        let reversed: Vec<_> = nets.iter().rev().copied().collect();
        shared
            .ip
            .entry(shared.hasher.hash_one(&reversed))
            .or_default()
            .push(Arc::clone(&original));
        let other = shared.ip(reversed.clone());
        assert_eq!(
            other.nets(),
            reversed,
            "hash collision must preserve ordered nets"
        );
        assert!(!Arc::ptr_eq(&original, &other));
        assert!(Arc::ptr_eq(&other, &shared.ip(reversed)));
    }
}
