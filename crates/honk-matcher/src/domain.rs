use crate::{eval::bounded_any, geo::GeoAssets, ip::SharedMatchers};
use regex::Regex;
use sha2::{Digest, Sha256};
use std::{borrow::Cow, collections::HashSet, sync::Arc};

#[derive(Debug, thiserror::Error)]
#[error("Invalid {kind} '{pattern}': {source}")]
pub struct PatternError {
    kind: &'static str,
    pattern: String,
    source: regex::Error,
}

#[derive(Debug, Clone)]
pub enum GeositeDomain {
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
pub struct GeositeMatcher {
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
    pub fn build<'a>(domains: impl IntoIterator<Item = &'a GeositeDomain>) -> Self {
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

    pub fn matches(&self, domain: &str) -> bool {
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
pub struct DomainMatcherDigest([u8; 32]);

impl DomainMatcherDigest {
    pub fn as_bytes(&self) -> &[u8; 32] {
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

    pub(crate) fn geosite<'a>(entries: impl Iterator<Item = &'a GeositeDomain>) -> Self {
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
pub enum DomainPattern {
    Literal(String),
    LabelSuffix(String),
    RawSuffix(String),
    Keyword(String),
    Regex(Regex),
    Geosite(Arc<GeositeMatcher>),
}

/// Alternatives lowered by each syntax before lookup; no dialect is needed at runtime.
#[derive(Debug, Clone, Default)]
pub struct DomainSet(pub Vec<DomainPattern>);

impl DomainSet {
    pub fn from_selectors(
        domains: &[String],
        suffixes: &[String],
        keywords: &[String],
        regexes: &[String],
        codes: &[String],
        assets: &GeoAssets,
        shared: &mut SharedMatchers,
    ) -> Result<(DomainMatcherDigest, Self), PatternError> {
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

    pub fn new<'a>(
        domains: &[String],
        suffixes: &'a [String],
        keywords: &'a [String],
        regexes: &'a [String],
        geosite: impl IntoIterator<Item = &'a GeositeDomain>,
        matchers: Vec<Arc<GeositeMatcher>>,
    ) -> Result<(DomainMatcherDigest, Self), PatternError> {
        let explicit = domains.len() + regexes.len() + suffixes.len() + keywords.len();
        let mut patterns = Vec::with_capacity(explicit + matchers.len());
        let mut entries = Vec::with_capacity(explicit);
        for pattern in regexes {
            let re = Regex::new(pattern).map_err(|error| PatternError {
                kind: "regex",
                pattern: pattern.clone(),
                source: error,
            })?;
            patterns.push(DomainPattern::Regex(re));
            entries.push((0, Cow::Borrowed(pattern.as_str())));
        }
        for wildcard in domains {
            let pattern = glob_to_regex(wildcard);
            let re = Regex::new(&pattern).map_err(|error| PatternError {
                kind: "pattern",
                pattern: wildcard.clone(),
                source: error,
            })?;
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

    pub fn matches(&self, domain: &str) -> bool {
        self.matches_bounded::<false>(domain, None)
    }

    pub fn matches_bounded<const BOUNDED: bool>(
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
}

/// Geosite sets are stored lowercased; query names almost always already are.
pub(crate) fn lowercase(domain: &str) -> std::borrow::Cow<'_, str> {
    if domain
        .bytes()
        .any(|b| b.is_ascii_uppercase() || !b.is_ascii())
    {
        std::borrow::Cow::Owned(domain.to_lowercase())
    } else {
        std::borrow::Cow::Borrowed(domain)
    }
}

fn glob_to_regex(pattern: &str) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_glob_to_regex() {
        assert_eq!(glob_to_regex("*.google.com"), r"^.*\.google\.com$");
        assert_eq!(glob_to_regex("test?.com"), r"^test.\.com$");
        assert_eq!(glob_to_regex("exact.com"), r"^exact\.com$");
    }

    #[test]
    fn suffix_boundaries_and_geosite_case() {
        let raw = DomainSet(vec![DomainPattern::RawSuffix("example.org".into())]);
        let label = DomainSet(vec![DomainPattern::LabelSuffix("example.org".into())]);
        assert!(raw.matches("badexample.org"));
        assert!(
            !label.matches("badexample.org"),
            "DNS suffix must start at a label boundary"
        );
        assert!(label.matches("example.org") && label.matches("a.example.org"));

        let domains = vec![
            GeositeDomain::Full("Example.COM".into()),
            GeositeDomain::Domain("google.com".into()),
            GeositeDomain::Keyword("Tube".into()),
            GeositeDomain::Regex(Regex::new(r"^ads\.").unwrap()),
        ];
        let m = GeositeMatcher::build(&domains);

        // Full: case-insensitive exact only
        assert!(m.matches("example.com"));
        assert!(m.matches("EXAMPLE.com"));
        assert!(!m.matches("www.example.com"));

        // Domain: itself + dot-boundary sub-domains, case-insensitive
        assert!(m.matches("google.com"));
        assert!(m.matches("WWW.Google.COM"));
        assert!(m.matches("a.b.google.com"));
        assert!(!m.matches("notgoogle.com"));
        assert!(!m.matches("google.com.evil.org"));

        // Keyword: case-sensitive substring (historical semantics)
        assert!(m.matches("www.YouTube.com"));
        assert!(!m.matches("www.youtube.com"));

        // Regex: matched against the original domain
        assert!(m.matches("ads.example.com"));
        assert!(!m.matches("ADS.example.com"));
        assert!(!m.matches("www.ads.example.com"));

        // Empty matcher never matches
        assert!(!GeositeMatcher::default().matches("example.com"));
    }

    #[test]
    fn lowercase_copies_only_names_that_change() {
        assert!(matches!(
            lowercase("www.example.com"),
            std::borrow::Cow::Borrowed(_)
        ));
        assert_eq!(lowercase("WWW.Example.com"), "www.example.com");
        assert_eq!(lowercase("É.example"), "é.example");
    }
}
