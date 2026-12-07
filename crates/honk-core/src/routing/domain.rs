//! Domain predicate matchers, geosite expansion matcher, and their build-local interner.

use super::{GeoAssets, SharedMatchers, bounded_any};
use honk_ebpf_common::ROUTING_FACT_CAPACITY;
use regex::Regex;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

#[derive(Debug, Clone)]
pub(crate) enum GeositeDomain {
    Full(String),
    Domain(String),
    Keyword(String),
    Regex(Regex),
}

/// Fast matcher over a compiled geosite domain list.
///
/// Lookup semantics mirror the historical per-entry `match_geosite_domain`:
/// `Full` is a case-insensitive exact match, `Domain` matches the host itself
/// or any dot-boundary sub-domain (case-insensitive), `Keyword` is a
/// case-sensitive substring match, and `Regex` runs against the original
/// (non-lowercased) domain.
#[derive(Debug, Clone, Default)]
pub(crate) struct GeositeMatcher {
    /// Exact host names, stored lowercased.
    full: std::collections::HashSet<String>,
    /// Dot-boundary suffixes, stored lowercased.
    suffix: std::collections::HashSet<String>,
    /// Case-sensitive substring automaton for keywords.
    keyword_ac: Option<aho_corasick::AhoCorasick>,
    /// Full regular expressions (matched against the original domain).
    regex: Vec<Regex>,
}

impl GeositeMatcher {
    pub(crate) fn build<'a>(domains: impl IntoIterator<Item = &'a GeositeDomain>) -> Self {
        let mut matcher = GeositeMatcher::default();
        let mut keywords: Vec<&str> = Vec::new();
        for d in domains {
            match d {
                GeositeDomain::Full(v) => {
                    matcher.full.insert(v.to_lowercase());
                }
                GeositeDomain::Domain(v) => {
                    matcher.suffix.insert(v.to_lowercase());
                }
                GeositeDomain::Keyword(v) => keywords.push(v.as_str()),
                GeositeDomain::Regex(re) => matcher.regex.push(re.clone()),
            }
        }
        if !keywords.is_empty() {
            matcher.keyword_ac = aho_corasick::AhoCorasick::new(&keywords).ok();
        }
        matcher
    }

    #[cfg(test)]
    pub(crate) fn matches(&self, domain: &str) -> bool {
        self.matches_bounded::<false>(domain, &lowercase(domain), None)
    }

    fn matches_bounded<const BOUNDED: bool>(
        &self,
        domain: &str,
        lower: &str,
        deadline: Option<std::time::Instant>,
    ) -> bool {
        if self.full.contains(lower) {
            return true;
        }
        // Dot-boundary suffix walk: check the host itself, then each parent.
        if !self.suffix.is_empty() {
            let mut d = lower;
            loop {
                if self.suffix.contains(d) {
                    return true;
                }
                match d.find('.') {
                    Some(i) => d = &d[i + 1..],
                    None => break,
                }
            }
        }
        if let Some(ac) = &self.keyword_ac
            && ac.is_match(domain)
        {
            return true;
        }
        bounded_any::<BOUNDED, _>(&self.regex, deadline, |re| re.is_match(domain))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct DomainMatcherDigest([u8; 32]);

impl DomainMatcherDigest {
    pub(super) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    fn from_entries(mut entries: Vec<(u8, Cow<'_, str>)>) -> Self {
        entries.sort_unstable();
        entries.dedup();
        let mut hash = Sha256::new();
        hash.update(b"honk.domain-matcher-key.v1\0");
        hash.update((entries.len() as u64).to_le_bytes());
        for (tag, text) in entries {
            hash.update([tag]);
            hash.update((text.len() as u64).to_le_bytes());
            hash.update(text.as_bytes());
        }
        Self(hash.finalize().into())
    }

    pub(super) fn geosite<'a>(entries: impl Iterator<Item = &'a GeositeDomain>) -> Self {
        Self::from_entries(entries.map(GeositeDomain::alternative).collect())
    }
}

impl GeositeDomain {
    fn alternative(&self) -> (u8, Cow<'_, str>) {
        match self {
            Self::Full(value) => (3, lowercase(value)),
            Self::Domain(value) => (4, lowercase(value)),
            Self::Keyword(value) => (5, Cow::Borrowed(value)),
            Self::Regex(value) => (6, Cow::Borrowed(value.as_str())),
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) enum DomainPattern {
    Literal(String),
    LabelSuffix(String),
    RawSuffix(String),
    Keyword(String),
    Regex(Regex),
    Geosite(Arc<GeositeMatcher>),
}

/// Alternatives lowered by each syntax before lookup; no dialect is needed at runtime.
#[derive(Debug, Clone, Default)]
pub(crate) struct DomainSet(pub(crate) Vec<DomainPattern>);

impl DomainSet {
    pub(super) fn from_selectors(
        domains: &[String],
        suffixes: &[String],
        keywords: &[String],
        regexes: &[String],
        codes: &[String],
        assets: &GeoAssets,
        shared: &mut SharedMatchers,
    ) -> anyhow::Result<(DomainMatcherDigest, Self)> {
        let mut selectors = Vec::new();
        let mut matchers = Vec::new();
        let mut seen = HashSet::new();
        for code in codes {
            let code = lowercase(code.trim());
            let matcher = shared.normalized_geosite(&code, assets);
            if codes.len() == 1 || seen.insert(Arc::as_ptr(&matcher)) {
                matchers.push(matcher);
                selectors.push(code);
            }
        }
        let entries = selectors
            .iter()
            .flat_map(|code| assets.geosite_entries(code));
        Self::new(domains, suffixes, keywords, regexes, entries, matchers)
    }

    pub(super) fn new<'a>(
        domains: &[String],
        suffixes: &'a [String],
        keywords: &'a [String],
        regexes: &'a [String],
        geosite: impl IntoIterator<Item = &'a GeositeDomain>,
        matchers: Vec<Arc<GeositeMatcher>>,
    ) -> anyhow::Result<(DomainMatcherDigest, Self)> {
        let explicit = domains.len() + regexes.len() + suffixes.len() + keywords.len();
        let mut patterns = Vec::with_capacity(explicit + matchers.len());
        let mut entries = Vec::with_capacity(explicit);
        for pattern in regexes {
            let re = Regex::new(pattern)
                .map_err(|error| anyhow::anyhow!("Invalid regex '{}': {}", pattern, error))?;
            patterns.push(DomainPattern::Regex(re));
            entries.push((0, Cow::Borrowed(pattern.as_str())));
        }
        for wildcard in domains {
            let pattern = glob_to_regex(wildcard);
            let re = Regex::new(&pattern)
                .map_err(|error| anyhow::anyhow!("Invalid pattern '{}': {}", wildcard, error))?;
            patterns.push(DomainPattern::Regex(re));
            entries.push((0, Cow::Owned(pattern)));
        }
        patterns.extend(suffixes.iter().cloned().map(DomainPattern::RawSuffix));
        patterns.extend(keywords.iter().cloned().map(DomainPattern::Keyword));
        patterns.extend(matchers.into_iter().map(DomainPattern::Geosite));
        entries.extend(suffixes.iter().map(|s| (1, Cow::Borrowed(s.as_str()))));
        entries.extend(keywords.iter().map(|s| (2, Cow::Borrowed(s.as_str()))));
        entries.extend(geosite.into_iter().map(GeositeDomain::alternative));
        Ok((DomainMatcherDigest::from_entries(entries), Self(patterns)))
    }

    pub(crate) fn matches(&self, domain: &str) -> bool {
        self.matches_bounded::<false>(domain, None)
    }

    pub(super) fn matches_bounded<const BOUNDED: bool>(
        &self,
        domain: &str,
        deadline: Option<std::time::Instant>,
    ) -> bool {
        let mut lower = None;
        bounded_any::<BOUNDED, _>(&self.0, deadline, |pattern| match pattern {
            DomainPattern::Literal(text) => domain == text,
            DomainPattern::LabelSuffix(suffix) => domain
                .strip_suffix(suffix.as_str())
                .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.')),
            DomainPattern::RawSuffix(suffix) => domain.ends_with(suffix),
            DomainPattern::Keyword(keyword) => domain.contains(keyword),
            DomainPattern::Regex(re) => re.is_match(domain),
            DomainPattern::Geosite(matcher) => matcher.matches_bounded::<BOUNDED>(
                domain,
                lower.get_or_insert_with(|| lowercase(domain)),
                deadline,
            ),
        })
    }

    #[cfg(test)]
    pub(crate) fn geosites(&self) -> impl Iterator<Item = &Arc<GeositeMatcher>> {
        self.0.iter().filter_map(|pattern| match pattern {
            DomainPattern::Geosite(matcher) => Some(matcher),
            _ => None,
        })
    }
}

/// Geosite sets are stored lowercased; query names almost always already are.
pub(super) fn lowercase(domain: &str) -> std::borrow::Cow<'_, str> {
    if domain
        .bytes()
        .any(|b| b.is_ascii_uppercase() || !b.is_ascii())
    {
        std::borrow::Cow::Owned(domain.to_lowercase())
    } else {
        std::borrow::Cow::Borrowed(domain)
    }
}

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

pub(super) fn glob_to_regex(pattern: &str) -> String {
    let mut re = String::from("^");
    for ch in pattern.chars() {
        match ch {
            '*' => re.push_str(".*"),
            '?' => re.push('.'),
            '.' | '+' | '(' | ')' | '|' | '^' | '$' | '{' | '}' | '[' | ']' | '\\' => {
                re.push('\\');
                re.push(ch);
            }
            c => re.push(c),
        }
    }
    re.push('$');
    re
}
