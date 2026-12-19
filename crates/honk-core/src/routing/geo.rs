#[cfg(any(test, feature = "native-api"))]
pub(crate) mod management;

use super::*;
use honk_matcher::geo::{
    GeoDiagnostic, parse_geoip_full, parse_geosite_full, validate_geoip, validate_geosite,
};
pub use honk_matcher::geo::{GeoipCategory, GeositeCategory, GeositeEntry, GeositeKind};
use regex::Regex;
use sha2::{Digest, Sha256};
use std::io::Read as _;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GeoAssetSnapshot {
    pub(crate) kind: &'static str,
    pub(crate) path: Option<std::path::PathBuf>,
    pub(crate) sha256: String,
    pub(crate) size_bytes: u64,
    pub(crate) modified_at: Option<std::time::SystemTime>,
}

#[derive(Debug, Clone)]
pub(crate) struct GeoSnapshot {
    pub(crate) fingerprint: [u8; 32],
    pub(crate) requirements: GeoRequirements,
    assets: Arc<[GeoAssetSnapshot]>,
}

impl AsRef<[GeoAssetSnapshot]> for GeoSnapshot {
    fn as_ref(&self) -> &[GeoAssetSnapshot] {
        &self.assets
    }
}

impl GeoSource {
    fn snapshot(&self, kind: &'static str) -> Option<GeoAssetSnapshot> {
        use std::fmt::Write as _;
        let Self::Present {
            bytes: Some(bytes),
            content_digest,
            path,
            modified_at,
        } = self
        else {
            return None;
        };
        let mut sha256 = String::with_capacity(64);
        for byte in content_digest {
            write!(sha256, "{byte:02x}").expect("writing to a String is infallible");
        }
        Some(GeoAssetSnapshot {
            kind,
            path: path.clone(),
            sha256,
            size_bytes: bytes.len() as u64,
            modified_at: *modified_at,
        })
    }
}

impl GeoSourceSet {
    pub(crate) fn snapshots(&self, requirements: &GeoRequirements) -> Vec<GeoAssetSnapshot> {
        [
            (
                !requirements.geosite_codes.is_empty(),
                "geosite",
                &self.geosite,
            ),
            (!requirements.geoip_codes.is_empty(), "geoip", &self.geoip),
        ]
        .into_iter()
        .filter(|(required, _, _)| *required)
        .filter_map(|(_, kind, source)| source.snapshot(kind))
        .collect()
    }

    pub(crate) fn freeze(
        &self,
        requirements: GeoRequirements,
        fingerprint: [u8; 32],
    ) -> GeoSnapshot {
        GeoSnapshot {
            fingerprint,
            assets: self.snapshots(&requirements).into(),
            requirements,
        }
    }
}

#[derive(Debug, Clone, Default, Eq, PartialEq)]
pub(crate) struct GeoRequirements {
    geosite_codes: std::collections::HashSet<String>,
    geoip_codes: std::collections::HashSet<String>,
}

impl GeoRequirements {
    pub(crate) fn for_dns(dns: &honk_config::dns::DnsConfig) -> Self {
        use honk_config::dns::{DnsCond, DnsDomainMatcher};
        let mut req = Self::default();
        let mut ips = Self::default();
        dns.visit_pipeline_geo(|code| req.add_geosite(code), |code| ips.add_geoip(code));
        req.geoip_codes = ips.geoip_codes;
        let request = dns.routing.effective_request();
        for condition in request
            .rules
            .iter()
            .map(|r| &r.conditions)
            .chain(dns.routing.response.rules.iter().map(|r| &r.conditions))
            .flatten()
        {
            match condition {
                DnsCond::Qname { matchers, .. } => {
                    for matcher in matchers {
                        if let DnsDomainMatcher::Geosite(code) = matcher {
                            req.add_geosite(code);
                        }
                    }
                }
                DnsCond::Ip { geoip, .. } => geoip.iter().for_each(|code| req.add_geoip(code)),
                _ => {}
            }
        }
        req
    }

    pub(crate) fn for_traffic(rules: &[RoutingRule]) -> Self {
        let mut requirements = Self::default();
        for rule in rules {
            for code in rule
                .condition
                .geosite
                .iter()
                .chain(&rule.condition.not.geosite)
            {
                requirements.add_geosite(code);
            }
            for code in rule
                .condition
                .geo_ip
                .iter()
                .chain(&rule.condition.not.geo_ip)
            {
                requirements.add_geoip(code);
            }
        }
        requirements
    }

    pub(crate) fn add_geosite(&mut self, code: &str) {
        let code = code.trim().to_lowercase();
        if !code.is_empty() {
            self.geosite_codes.insert(code);
        }
    }

    pub(crate) fn add_geoip(&mut self, code: &str) {
        let code = code.trim().to_lowercase();
        if !code.is_empty() && code != "private" {
            self.geoip_codes.insert(code);
        }
    }

    pub(crate) fn union(&self, other: &Self) -> Self {
        let mut union = self.clone();
        union
            .geosite_codes
            .extend(other.geosite_codes.iter().cloned());
        union.geoip_codes.extend(other.geoip_codes.iter().cloned());
        union
    }
}

#[derive(Clone)]
enum GeoSource {
    Unused,
    Missing,
    Present {
        bytes: Option<Arc<[u8]>>,
        content_digest: [u8; 32],
        path: Option<std::path::PathBuf>,
        modified_at: Option<std::time::SystemTime>,
    },
}

impl GeoSource {
    #[cfg(test)]
    fn present(bytes: Vec<u8>) -> Self {
        Self::captured(bytes.into())
    }

    fn captured(bytes: Arc<[u8]>) -> Self {
        let content_digest = Sha256::digest(&bytes).into();
        Self::Present {
            bytes: Some(bytes),
            content_digest,
            path: None,
            modified_at: None,
        }
    }

    fn digest(content_digest: [u8; 32]) -> Self {
        Self::Present {
            bytes: None,
            content_digest,
            path: None,
            modified_at: None,
        }
    }
    fn bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Present { bytes, .. } => bytes.as_deref(),
            Self::Unused | Self::Missing => None,
        }
    }

    fn with_metadata(
        mut self,
        source_path: Option<std::path::PathBuf>,
        source_modified_at: Option<std::time::SystemTime>,
    ) -> Self {
        if let Self::Present {
            path, modified_at, ..
        } = &mut self
        {
            *path = source_path;
            *modified_at = source_modified_at;
        }
        self
    }
}

#[derive(Clone)]
pub(crate) struct GeoSourceSet {
    geosite: GeoSource,
    geoip: GeoSource,
    fingerprint: [u8; 32],
}

impl std::fmt::Debug for GeoSourceSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeoSourceSet")
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

impl GeoSourceSet {
    pub(crate) fn assets(&self, requirements: &GeoRequirements) -> GeoAssets {
        GeoAssets::from_bytes(
            self.geosite.bytes(),
            &requirements.geosite_codes,
            self.geoip.bytes(),
            &requirements.geoip_codes,
            report_geo,
        )
    }

    pub(crate) fn load(requirements: &GeoRequirements) -> Self {
        let geosite = capture_source(!requirements.geosite_codes.is_empty(), "geosite.dat");
        let geoip = capture_source(!requirements.geoip_codes.is_empty(), "geoip.dat");
        Self::from_sources(geosite, geoip)
    }

    #[cfg(test)]
    pub(crate) fn load_captured(
        requirements: &GeoRequirements,
        data_dir: &std::path::Path,
        mut read: impl FnMut(&std::path::Path) -> std::io::Result<Arc<[u8]>>,
    ) -> std::io::Result<Self> {
        let sources = Self::capture_for_admission(requirements, data_dir, |_, path| read(path))?;
        sources.validate(requirements)?;
        Ok(sources)
    }

    pub(crate) fn probe_union(first: &GeoRequirements, second: &GeoRequirements) -> Self {
        let geosite = probe_source_digest(
            !first.geosite_codes.is_empty() || !second.geosite_codes.is_empty(),
            find_geosite_dat,
        );
        let geoip = probe_source_digest(
            !first.geoip_codes.is_empty() || !second.geoip_codes.is_empty(),
            find_geoip_dat,
        );
        Self::from_sources(geosite, geoip)
    }

    fn from_sources(geosite: GeoSource, geoip: GeoSource) -> Self {
        let fingerprint = fingerprint_sources(
            &geosite,
            !matches!(&geosite, GeoSource::Unused),
            &geoip,
            !matches!(&geoip, GeoSource::Unused),
        );
        Self {
            geosite,
            geoip,
            fingerprint,
        }
    }

    pub(crate) fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }

    #[cfg(test)]
    pub(crate) fn from_bytes(geosite: Vec<u8>, geoip: Vec<u8>) -> Self {
        Self::from_sources(GeoSource::present(geosite), GeoSource::present(geoip))
    }

    pub(crate) fn fingerprint_for(&self, requirements: &GeoRequirements) -> [u8; 32] {
        fingerprint_sources(
            &self.geosite,
            !requirements.geosite_codes.is_empty(),
            &self.geoip,
            !requirements.geoip_codes.is_empty(),
        )
    }
}

// Geo codes, local paths and parser errors belong to the formatter, not the event.
macro_rules! geo_warning {
    ($reason:literal, $($detail:tt)+) => {
        tracing::warn!(parent: &tracing::warn_span!("geo", $($detail)+),
            reason = $reason, message = "Geo asset warning")
    };
}

fn capture_source(required: bool, name: &str) -> GeoSource {
    if !required {
        return GeoSource::Unused;
    }
    let Some(path) = find_dat(name) else {
        geo_warning!("asset_missing", asset = name);
        return GeoSource::Missing;
    };
    match capture_file(&path) {
        Ok(source) => source,
        Err(error) => {
            geo_warning!("read_failed", path = %path.display(), cause = %error);
            GeoSource::Missing
        }
    }
}

fn capture_file(path: &std::path::Path) -> std::io::Result<GeoSource> {
    use std::os::unix::fs::MetadataExt as _;
    let mut file = std::fs::File::open(path)?;
    let before = file.metadata().ok();
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    let modified_at = before
        .zip(file.metadata().ok())
        .and_then(|(before, after)| {
            (before.is_file()
                && before.len() == bytes.len() as u64
                && before.len() == after.len()
                && before.modified().ok() == after.modified().ok()
                && before.ctime() == after.ctime()
                && before.ctime_nsec() == after.ctime_nsec())
            .then(|| after.modified().ok())
            .flatten()
        });
    Ok(GeoSource::captured(bytes.into())
        .with_metadata(Some(std::path::absolute(path)?), modified_at))
}

fn probe_source_digest(required: bool, find: fn() -> Option<std::path::PathBuf>) -> GeoSource {
    if !required {
        return GeoSource::Unused;
    }
    let Some(path) = find() else {
        return GeoSource::Missing;
    };
    match digest_file(&path) {
        Ok(digest) => GeoSource::digest(digest),
        Err(error) => {
            geo_warning!("read_failed", path = %path.display(), cause = %error);
            GeoSource::Missing
        }
    }
}

fn digest_file(path: &std::path::Path) -> std::io::Result<[u8; 32]> {
    let mut file = std::fs::File::open(path)?;
    let mut hash = Sha256::new();
    let mut buffer = [0_u8; 16 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            return Ok(hash.finalize().into());
        }
        hash.update(&buffer[..read]);
    }
}

fn fingerprint_sources(
    geosite: &GeoSource,
    geosite_required: bool,
    geoip: &GeoSource,
    geoip_required: bool,
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"honk.geo-source-set.v1\0");
    update_source_fingerprint(&mut hash, b"geosite.dat\0", geosite, geosite_required);
    update_source_fingerprint(&mut hash, b"geoip.dat\0", geoip, geoip_required);
    hash.finalize().into()
}

fn update_source_fingerprint(hash: &mut Sha256, domain: &[u8], source: &GeoSource, required: bool) {
    hash.update(domain);
    match (required, source) {
        (false, _) => hash.update([0]),
        (true, GeoSource::Present { content_digest, .. }) => {
            hash.update([2]);
            hash.update(content_digest);
        }
        (true, GeoSource::Unused | GeoSource::Missing) => hash.update([1]),
    }
}

fn report_geo(diagnostic: GeoDiagnostic<'_>) {
    match diagnostic {
        GeoDiagnostic::BadGeosite(error) => geo_warning!("invalid_geosite", cause = %error),
        GeoDiagnostic::BadGeoip(error) => geo_warning!("invalid_geoip", cause = %error),
        GeoDiagnostic::SkippedGeosite(code, error) => {
            geo_warning!("invalid_entry", code, cause = %error)
        }
        GeoDiagnostic::DuplicateGeosite(code, dropped) => {
            geo_warning!("duplicate_geosite", code, dropped)
        }
        GeoDiagnostic::DuplicateGeoip(code, dropped) => {
            geo_warning!("duplicate_geoip", code, dropped)
        }
        GeoDiagnostic::EmptyGeosite(code) => geo_warning!("empty_geosite", code),
        GeoDiagnostic::MissingGeosite(code) => tracing::debug!(
            code,
            "geosite.dat unavailable; geosite conditions match nothing"
        ),
        GeoDiagnostic::EmptyGeoip(code) => geo_warning!("empty_geoip", code),
        GeoDiagnostic::MissingGeoip(code) => tracing::debug!(
            "geoip.dat unavailable; geoip condition '{}' matches nothing",
            code
        ),
        GeoDiagnostic::ExpandedGeoip(count) => {
            tracing::debug!("expanded geoip codes into {} CIDRs", count)
        }
    }
}

/// Locate geosite.dat for tooling queries (`honk-tool geosite`): an explicit
/// `--file` path wins at the call site; otherwise the runtime data directory
/// precedes the old data directory, working directory, honk shares, and dae's legacy locations.
pub fn find_geosite_dat() -> Option<std::path::PathBuf> {
    find_dat("geosite.dat")
}

fn find_dat(name: &str) -> Option<std::path::PathBuf> {
    find_dat_from(name, honk_config::paths::data_dir())
}

fn find_dat_from(name: &str, data_dir: &std::path::Path) -> Option<std::path::PathBuf> {
    if let Ok(asset) = std::env::var("DAE_LOCATION_ASSET") {
        let path = std::path::Path::new(&asset).join(name);
        if path.is_file() {
            return Some(path);
        }
    }
    let mut path = data_dir.join(name);
    if path.is_file() {
        return Some(path);
    }
    for directory in [
        honk_config::paths::LEGACY_DATA_DIR,
        ".",
        "/usr/local/share/honk",
        "/usr/share/honk",
        "/usr/local/share/dae",
        "/usr/share/dae",
        "/etc/dae",
    ] {
        path.clear();
        path.push(directory);
        path.push(name);
        if path.is_file() {
            return Some(path);
        }
    }
    None
}

/// Locate geoip.dat for tooling queries (`honk-tool geoip`); see
/// [`find_geosite_dat`].
pub fn find_geoip_dat() -> Option<std::path::PathBuf> {
    find_dat("geoip.dat")
}

/// Validate a `geosite.dat` or `geoip.dat` file directly by path without
/// touching global data-dir state or constructing a `Router`.
pub fn validate_geo_file(path: &std::path::Path, is_geosite: bool) -> Result<(), String> {
    let bytes =
        std::fs::read(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    if bytes.is_empty() {
        return Err("geo asset is empty".into());
    }
    if is_geosite {
        validate_geosite(&bytes).map_err(|e| e.to_string())?;
        let categories = parse_geosite_full(&bytes).map_err(|e| e.to_string())?;
        if categories.is_empty() {
            return Err("geosite asset contains no categories".into());
        }
        for category in &categories {
            for entry in &category.entries {
                if entry.kind == GeositeKind::Regex {
                    Regex::new(&entry.value).map_err(|e| {
                        format!("invalid regex in geosite category {}: {e}", category.code)
                    })?;
                }
            }
        }
    } else {
        validate_geoip(&bytes).map_err(|e| e.to_string())?;
        let categories = parse_geoip_full(&bytes).map_err(|e| e.to_string())?;
        if categories.is_empty() {
            return Err("geoip asset contains no categories".into());
        }
    }
    Ok(())
}

/// Full-content scan of a geosite.dat file.
#[derive(Debug, Clone)]
pub struct GeositeScan {
    categories: Vec<GeositeCategory>,
}

impl GeositeScan {
    pub fn load(path: &std::path::Path) -> anyhow::Result<Self> {
        let data = std::fs::read(path)
            .map_err(|e| anyhow::anyhow!("failed to read {}: {}", path.display(), e))?;
        let categories = parse_geosite_full(&data)
            .map_err(|e| anyhow::anyhow!("failed to parse {}: {}", path.display(), e))?;
        Ok(Self { categories })
    }

    pub fn categories(&self) -> &[GeositeCategory] {
        &self.categories
    }

    /// Category lookup by exact code, case-insensitive.
    pub fn category(&self, code: &str) -> Option<&GeositeCategory> {
        self.categories
            .iter()
            .find(|c| c.code.eq_ignore_ascii_case(code))
    }

    /// Reverse lookup: every `(category, entry)` whose matcher semantics
    /// would match `domain` (mirrors `GeositeMatcher`: Full is a
    /// case-insensitive exact match, Domain a dot-boundary suffix match,
    /// Keyword a case-sensitive substring, Regex against the raw domain).
    pub fn find<'a>(&'a self, domain: &str) -> Vec<(&'a GeositeCategory, &'a GeositeEntry)> {
        let mut out = Vec::new();
        for cat in &self.categories {
            for entry in &cat.entries {
                if entry_matches(entry, domain) {
                    out.push((cat, entry));
                }
            }
        }
        out
    }
}

fn entry_matches(entry: &GeositeEntry, domain: &str) -> bool {
    match entry.kind {
        GeositeKind::Full => entry.value.eq_ignore_ascii_case(domain),
        GeositeKind::Domain => {
            let host = domain.to_lowercase();
            let suffix = entry.value.to_lowercase();
            host == suffix
                || host
                    .strip_suffix(&suffix)
                    .is_some_and(|head| head.ends_with('.'))
        }
        GeositeKind::Keyword => domain.contains(&entry.value),
        GeositeKind::Regex => Regex::new(&entry.value).is_ok_and(|re| re.is_match(domain)),
    }
}

/// Full-content scan of a geoip.dat file.
#[derive(Debug, Clone)]
pub struct GeoipScan {
    categories: Vec<GeoipCategory>,
}

impl GeoipScan {
    pub fn load(path: &std::path::Path) -> anyhow::Result<Self> {
        let data = std::fs::read(path)
            .map_err(|e| anyhow::anyhow!("failed to read {}: {}", path.display(), e))?;
        let categories = parse_geoip_full(&data)
            .map_err(|e| anyhow::anyhow!("failed to parse {}: {}", path.display(), e))?;
        Ok(Self { categories })
    }

    pub fn categories(&self) -> &[GeoipCategory] {
        &self.categories
    }

    /// Code lookup, case-insensitive.
    pub fn category(&self, code: &str) -> Option<&GeoipCategory> {
        self.categories
            .iter()
            .find(|c| c.code.eq_ignore_ascii_case(code))
    }

    /// Longest-prefix match: every `(code, cidr)` pair sharing the longest
    /// prefix that contains `ip` (ties across codes are all returned).
    pub fn lookup(&self, ip: IpAddr) -> Vec<(&GeoipCategory, ipnet::IpNet)> {
        let mut best: Option<u8> = None;
        let mut out = Vec::new();
        for cat in &self.categories {
            for net in &cat.cidrs {
                if !net.contains(&ip) {
                    continue;
                }
                let plen = net.prefix_len();
                match best {
                    Some(b) if b > plen => {}
                    Some(b) if b == plen => out.push((cat, *net)),
                    _ => {
                        best = Some(plen);
                        out.clear();
                        out.push((cat, *net));
                    }
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod scan_tests {
    use super::*;

    mod interning;

    #[test]
    fn captured_geo_metadata_survives_disk_replacement() {
        let directory = tempfile::tempdir_in(".").unwrap();
        let path = directory.path().join("geosite.dat");
        let relative = path.strip_prefix(std::env::current_dir().unwrap()).unwrap();
        let bytes = geosite_dat(&[("test", vec![domain_msg(3, "old.example", &[])])]);
        std::fs::write(&path, &bytes).unwrap();
        let modified_at = std::fs::metadata(&path).unwrap().modified().unwrap();
        let sources =
            GeoSourceSet::from_sources(capture_file(relative).unwrap(), GeoSource::Unused);
        std::fs::write(&path, b"no longer a geo database").unwrap();
        let config = honk_config::parser::parse_dae_config(
            "routing {\n domain(geosite:test) -> block\n fallback: direct\n }",
        )
        .unwrap();
        let router = Router::from_config_with_geo_sources(&config.routing, &sources).unwrap();
        let asset = &router.geo().as_ref()[0];
        assert_eq!(asset.kind, "geosite");
        assert_eq!(asset.path, Some(std::path::absolute(&path).unwrap()));
        assert_eq!(asset.sha256, crate::configuration::digest(&bytes));
        assert_eq!(asset.size_bytes, bytes.len() as u64);
        assert_eq!(asset.modified_at, Some(modified_at));
        let connection = |domain: &str| ConnectionInfo {
            domain: Some(domain.into()),
            dst_ip: "192.0.2.1".parse().unwrap(),
            dst_port: 443,
            src_ip: "192.0.2.2".parse().unwrap(),
            src_port: 12345,
            protocol: "tcp",
            process_name: None,
            mac: None,
            dscp: None,
        };
        assert_eq!(router.route(&connection("old.example")), "block");
        assert_eq!(router.route(&connection("new.example")), "direct");

        let requirements = &router.geo().requirements;
        let synthetic = GeoSourceSet::from_bytes(bytes.clone(), Vec::new()).snapshots(requirements);
        assert_eq!(synthetic[0].path, None);
        assert_eq!(synthetic[0].modified_at, None);
        let overlay = GeoSourceSet::load_captured(requirements, directory.path(), |_| {
            Ok(Arc::from(bytes.as_slice()))
        })
        .unwrap()
        .snapshots(requirements);
        assert!(overlay[0].path.is_some());
        assert_eq!(overlay[0].modified_at, None);

        let mut mismatched = asset.clone();
        mismatched.sha256 = "0".repeat(64);
        assert!(GeoSourceSet::from_assets(requirements, vec![(mismatched, bytes.into())]).is_err());
    }

    #[test]
    fn offline_geo_rejects_malformed_bytes_without_changing_runtime_leniency() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("geosite.dat"), []).unwrap();
        let mut requirements = GeoRequirements::default();
        requirements.add_geosite("test");
        let malformed = geosite_dat(&[("test", vec![domain_msg(1, "[", &[])])]);
        assert!(
            honk_matcher::geo::parse_geosite_index(
                &malformed,
                &requirements.geosite_codes,
                false,
                report_geo
            )
            .is_ok()
        );
        let result = GeoSourceSet::load_captured(&requirements, directory.path(), |_| {
            Ok(malformed.clone().into())
        });
        assert_eq!(
            result.err().unwrap().kind(),
            std::io::ErrorKind::InvalidData
        );
        let result = GeoSourceSet::load_captured(&requirements, directory.path(), |_| {
            Err(std::io::ErrorKind::NotFound.into())
        });
        assert_eq!(result.err().unwrap().kind(), std::io::ErrorKind::NotFound);
        let result = GeoSourceSet::load_captured(&requirements, directory.path(), |_| {
            Err(std::io::ErrorKind::PermissionDenied.into())
        });
        assert_eq!(
            result.err().unwrap().kind(),
            std::io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn geoip_code_expanding_to_nothing_warns_like_geosite() {
        let output = tempfile::NamedTempFile::new().unwrap();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(Arc::new(output.reopen().unwrap()))
            .finish();
        let dat = geoip_dat(&[("cn", vec![(&[1, 0, 0, 0], 8)])]);
        let codes: std::collections::HashSet<String> =
            ["cn".to_string(), "zz".to_string()].into_iter().collect();
        let assets =
            GeoAssets::from_bytes(None, &Default::default(), Some(&dat), &codes, report_geo);
        tracing::subscriber::with_default(subscriber, || {
            assert_eq!(assets.geoip_nets(&["cn".into()]).len(), 1);
            assert!(assets.geoip_nets(&["zz".into()]).is_empty());
        });
        let output = std::fs::read_to_string(output.path()).unwrap();
        let warnings: Vec<_> = output
            .lines()
            .filter(|line| line.contains("WARN"))
            .collect();
        assert_eq!(
            warnings.len(),
            1,
            "matching code cn must stay quiet: {output}"
        );
        assert!(warnings[0].contains("empty_geoip") && warnings[0].contains("zz"));
    }

    #[test]
    fn missing_geo_asset_warns_only_when_required() {
        // Callsite interest is process-global; a parallel test without a default
        // Dispatch can cache NoSubscriber's interest while this one captures.
        if crate::test_support::run_exact_in_child(
            "HONK_GEO_WARN_CHILD",
            "routing::geo::scan_tests::missing_geo_asset_warns_only_when_required",
        ) {
            return;
        }
        let output = tempfile::NamedTempFile::new().unwrap();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(Arc::new(output.reopen().unwrap()))
            .finish();
        let directory = tempfile::tempdir().unwrap();
        let missing = directory.path().join("missing-geosite.dat");
        let name = missing.to_str().unwrap();
        tracing::subscriber::with_default(subscriber, || {
            assert!(matches!(capture_source(false, name), GeoSource::Unused));
            assert_eq!(output.as_file().metadata().unwrap().len(), 0);
            assert!(matches!(capture_source(true, name), GeoSource::Missing));
        });
        let output = std::fs::read_to_string(output.path()).unwrap();
        assert!(output.contains("WARN"));
        assert!(output.contains("asset_missing"));
        assert!(output.contains(name), "{output}");
    }

    fn push_varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(b);
                return;
            }
            out.push(b | 0x80);
        }
    }

    fn push_field(tag: u32, wire: u8, out: &mut Vec<u8>) {
        push_varint(((tag as u64) << 3) | wire as u64, out);
    }

    fn push_len_delim(tag: u32, payload: &[u8], out: &mut Vec<u8>) {
        push_field(tag, 2, out);
        push_varint(payload.len() as u64, out);
        out.extend_from_slice(payload);
    }

    fn push_varint_field(tag: u32, v: u64, out: &mut Vec<u8>) {
        push_field(tag, 0, out);
        push_varint(v, out);
    }

    fn domain_msg(dtype: i32, value: &str, attrs: &[(&str, Option<bool>)]) -> Vec<u8> {
        let mut m = Vec::new();
        push_varint_field(1, dtype as u64, &mut m);
        push_len_delim(2, value.as_bytes(), &mut m);
        for (key, bv) in attrs {
            let mut a = Vec::new();
            push_len_delim(1, key.as_bytes(), &mut a);
            if let Some(b) = bv {
                push_varint_field(2, u64::from(*b), &mut a);
            }
            push_len_delim(3, &a, &mut m);
        }
        m
    }

    fn geosite_dat(categories: &[(&str, Vec<Vec<u8>>)]) -> Vec<u8> {
        let mut dat = Vec::new();
        for (code, domains) in categories {
            let mut e = Vec::new();
            push_len_delim(1, code.as_bytes(), &mut e);
            for d in domains {
                push_len_delim(2, d, &mut e);
            }
            push_len_delim(1, &e, &mut dat);
        }
        dat
    }

    type CidrSpec<'a> = (&'a [u8], u32);

    fn geoip_dat(categories: &[(&str, Vec<CidrSpec>)]) -> Vec<u8> {
        let mut dat = Vec::new();
        for (code, cidrs) in categories {
            let mut e = Vec::new();
            push_len_delim(1, code.as_bytes(), &mut e);
            for (ip, prefix) in cidrs {
                let mut c = Vec::new();
                push_len_delim(1, ip, &mut c);
                push_varint_field(2, u64::from(*prefix), &mut c);
                push_len_delim(2, &c, &mut e);
            }
            push_len_delim(1, &e, &mut dat);
        }
        dat
    }

    fn scan_geosite(dat: &[u8]) -> GeositeScan {
        GeositeScan {
            categories: parse_geosite_full(dat).unwrap(),
        }
    }

    #[test]
    fn decodes_entry_attributes() {
        let dat = geosite_dat(&[(
            "TEST",
            vec![
                domain_msg(
                    2,
                    "example.com",
                    &[("cn", Some(true)), ("ads", Some(false))],
                ),
                domain_msg(3, "plain.example", &[]),
            ],
        )]);
        let scan = scan_geosite(&dat);
        let cat = scan.category("test").unwrap();
        assert_eq!(cat.entries.len(), 2);
        assert_eq!(cat.entries[0].kind, GeositeKind::Domain);
        assert_eq!(cat.entries[0].attrs, vec!["cn", "!ads"]);
        assert_eq!(cat.entries[1].kind, GeositeKind::Full);
        assert!(cat.entries[1].attrs.is_empty());
    }

    #[test]
    fn find_mirrors_routing_match_semantics() {
        let dat = geosite_dat(&[(
            "MIX",
            vec![
                domain_msg(3, "exact.example", &[]),
                domain_msg(2, "suffix.example", &[]),
                domain_msg(0, "KeyWord", &[]),
                domain_msg(1, "^re-[0-9]+\\.example$", &[]),
            ],
        )]);
        let scan = scan_geosite(&dat);
        let hit = |d: &str| scan.find(d).len();

        assert_eq!(hit("EXACT.example"), 1); // full: case-insensitive exact
        assert_eq!(hit("www.exact.example"), 0);
        assert_eq!(hit("a.suffix.example"), 1); // domain: dot-boundary suffix
        assert_eq!(hit("notasuffix.example"), 0);
        assert_eq!(hit("xKeyWordx"), 1); // keyword: case-sensitive substring
        assert_eq!(hit("xkeywordx"), 0);
        assert_eq!(hit("re-42.example"), 1); // regex: real match
        assert_eq!(hit("re-x.example"), 0);
    }

    #[test]
    fn geoip_lookup_is_longest_prefix() {
        let dat = geoip_dat(&[
            ("BROAD", vec![(&[1, 0, 0, 0], 8)]),
            ("NARROW", vec![(&[1, 2, 3, 0], 24)]),
            (
                "V6",
                vec![(&[0x20, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 32)],
            ),
        ]);
        let scan = GeoipScan {
            categories: parse_geoip_full(&dat).unwrap(),
        };

        let hits = scan.lookup("1.2.3.4".parse::<IpAddr>().unwrap());
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].0.code, "NARROW");

        let hits = scan.lookup("1.9.9.9".parse::<IpAddr>().unwrap());
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].0.code, "BROAD");

        let hits = scan.lookup("2001::1".parse::<IpAddr>().unwrap());
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].0.code, "V6");

        assert!(scan.lookup("9.9.9.9".parse::<IpAddr>().unwrap()).is_empty());
    }

    fn assets_for(dat: &[u8], codes: &[&str]) -> GeoAssets {
        let set: std::collections::HashSet<String> = codes.iter().map(|c| c.to_string()).collect();
        GeoAssets::from_bytes(Some(dat), &set, None, &Default::default(), report_geo)
    }

    #[test]
    fn a_duplicate_category_code_warns_and_keeps_the_last_block() {
        let output = tempfile::NamedTempFile::new().unwrap();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(Arc::new(output.reopen().unwrap()))
            .finish();
        let site = geosite_dat(&[
            ("DUP", vec![domain_msg(2, "first.example", &[])]),
            ("DUP", vec![domain_msg(2, "second.example", &[])]),
            ("ONCE", vec![domain_msg(2, "only.example", &[])]),
        ]);
        let ip = geoip_dat(&[
            ("dup", vec![(&[1, 0, 0, 0], 8)]),
            ("dup", vec![(&[2, 0, 0, 0], 8)]),
        ]);
        let site_codes: std::collections::HashSet<String> = ["dup".to_string(), "once".to_string()]
            .into_iter()
            .collect();
        let ip_codes: std::collections::HashSet<String> = ["dup".to_string()].into_iter().collect();

        let assets = tracing::subscriber::with_default(subscriber, || {
            GeoAssets::from_bytes(Some(&site), &site_codes, Some(&ip), &ip_codes, report_geo)
        });

        let output = std::fs::read_to_string(output.path()).unwrap();
        for reason in ["duplicate_geosite", "duplicate_geoip"] {
            let mut matches = output.lines().filter(|line| line.contains(reason));
            let warning = matches.next().expect(reason);
            assert!(
                warning.contains("code=")
                    && warning.contains("\"dup\"")
                    && warning.contains("dropped=1"),
                "{warning}"
            );
            assert!(matches.next().is_none());
        }
        assert!(
            !output.contains("once"),
            "a unique code must stay quiet: {output}"
        );

        let domains = assets.geosite_entries("dup");
        assert_eq!(domains.clone().count(), 1);
        let matcher = GeositeMatcher::build(domains);
        assert!(matcher.matches("www.second.example"));
        assert!(!matcher.matches("www.first.example"));
        assert_eq!(
            assets.geoip_nets(&["dup".into()]),
            vec!["2.0.0.0/8".parse::<ipnet::IpNet>().unwrap()]
        );
    }

    /// Real-dat cross-check: routing expansion of `category@attr` must select
    /// exactly the entries `GeositeScan` reports as carrying that attribute
    /// (what `honk-tool geosite show <category> --attr <attr>` lists).
    /// Skipped when no geosite.dat is available.
    ///
    /// Note: a `!key` attribute (negative marker, stored verbatim in the dat)
    /// never EqualFold-matches `key` — dae semantics are plain key equality,
    /// so `didi@cn` correctly excludes `@!cn` entries.
    #[test]
    fn attr_expansion_matches_tool_scan_on_real_dat() {
        let Some(path) = find_geosite_dat() else {
            eprintln!("no geosite.dat available; skipping");
            return;
        };
        let scan = GeositeScan::load(&path).unwrap();
        // Pick a category with a positive attribute key so the assertion is
        // meaningful on any real dat.
        let Some((cat, attr)) = scan.categories().iter().find_map(|c| {
            c.entries
                .iter()
                .find_map(|e| e.attrs.iter().find(|a| !a.starts_with('!')).map(|a| (c, a)))
        }) else {
            eprintln!("geosite.dat has no positively-attributed entries; skipping");
            return;
        };

        let tool_count = cat
            .entries
            .iter()
            .filter(|e| e.attrs.iter().any(|a| a.eq_ignore_ascii_case(attr)))
            .count();
        assert!(tool_count > 0);

        let mut requirements = GeoRequirements::default();
        let selector = format!("{}@{}", cat.code, attr).to_lowercase();
        requirements.add_geosite(&selector);
        let assets = GeoSourceSet::load(&requirements).assets(&requirements);
        assert_eq!(
            assets.geosite_entries(&selector).count(),
            tool_count,
            "routing vs tool attr count"
        );
    }

    #[test]
    fn fingerprints_track_only_selected_asset_bytes_and_state() {
        let first = GeoSourceSet::from_sources(
            GeoSource::present(b"geosite-a".to_vec()),
            GeoSource::present(b"geoip-a".to_vec()),
        );
        let geosite_changed = GeoSourceSet::from_sources(
            GeoSource::present(b"geosite-b".to_vec()),
            GeoSource::present(b"geoip-a".to_vec()),
        );
        let geoip_changed = GeoSourceSet::from_sources(
            GeoSource::present(b"geosite-a".to_vec()),
            GeoSource::present(b"geoip-b".to_vec()),
        );
        assert_ne!(first.fingerprint(), geosite_changed.fingerprint());
        assert_ne!(first.fingerprint(), geoip_changed.fingerprint());

        let mut geosite_only = GeoRequirements::default();
        geosite_only.add_geosite("test");
        assert_eq!(
            first.fingerprint_for(&geosite_only),
            geoip_changed.fingerprint_for(&geosite_only)
        );
        assert_ne!(
            GeoSourceSet::from_sources(GeoSource::Missing, GeoSource::Unused).fingerprint(),
            GeoSourceSet::from_sources(GeoSource::Unused, GeoSource::Unused).fingerprint()
        );
    }

    #[test]
    fn negated_traffic_geo_codes_are_captured_and_compiled() {
        let condition = honk_config::routing::RoutingCondition {
            not: honk_config::routing::RoutingNotCondition {
                geosite: vec![" BLOCKED ".into()],
                geo_ip: vec![" TEST ".into(), "private".into()],
                ..Default::default()
            },
            ..Default::default()
        };
        let rule = RoutingRule {
            name: "negative-geo".into(),
            condition,
            outbound: honk_config::routing::RoutingOutbound::Simple("proxy".into()),
            priority: 0,
            must: false,
            mark: None,
        };
        let requirements = GeoRequirements::for_traffic(std::slice::from_ref(&rule));
        assert_eq!(
            requirements.geosite_codes,
            std::collections::HashSet::from(["blocked".to_string()])
        );
        assert_eq!(
            requirements.geoip_codes,
            std::collections::HashSet::from(["test".to_string()])
        );

        let geosite = geosite_dat(&[("BLOCKED", vec![domain_msg(3, "blocked.example", &[])])]);
        let geoip = geoip_dat(&[("TEST", vec![(&[1, 2, 3, 0], 24)])]);
        let sources =
            GeoSourceSet::from_sources(GeoSource::present(geosite), GeoSource::present(geoip));
        let mut routing = honk_config::routing::RoutingConfig::default();
        routing.rules = vec![rule];
        let router = Router::from_config_with_geo_sources(&routing, &sources).unwrap();
        let connection = |domain: &str, ip: &str| ConnectionInfo {
            domain: Some(domain.into()),
            dst_ip: ip.parse().unwrap(),
            dst_port: 443,
            src_ip: "192.0.2.1".parse().unwrap(),
            src_port: 12345,
            protocol: "tcp",
            process_name: None,
            mac: None,
            dscp: None,
        };

        assert_eq!(
            router.route(&connection("allowed.example", "8.8.8.8")),
            "proxy"
        );
        assert_eq!(
            router.route(&connection("blocked.example", "8.8.8.8")),
            "direct"
        );
        assert_eq!(
            router.route(&connection("allowed.example", "1.2.3.4")),
            "direct"
        );

        let mut dns = honk_config::dns::DnsConfig::default();
        dns.routing.request.rules = vec![honk_config::dns::DnsRequestRule {
            conditions: vec![honk_config::dns::DnsCond::Qname {
                not: false,
                matchers: vec![honk_config::dns::DnsDomainMatcher::Geosite(
                    "blocked".into(),
                )],
            }],
            action: honk_config::dns::DnsRequestAction::Reject,
        }];
        dns.routing.response.rules = vec![honk_config::dns::DnsResponseRule {
            conditions: vec![honk_config::dns::DnsCond::Ip {
                not: false,
                cidrs: Vec::new(),
                geoip: vec!["test".into()],
            }],
            action: honk_config::dns::DnsResponseAction::Reject,
        }];
        let dns_router = crate::dns::fixtures::compile(&dns, &sources, &mut Default::default());
        assert_eq!(
            crate::dns::fixtures::policy_answer(&dns_router, "blocked.example", 1, &[], None)
                .unwrap()
                .0,
            honk_dns::outcome::OutcomeStatus::Rejected
        );
        assert_eq!(
            crate::dns::fixtures::policy_answer(
                &dns_router,
                "allowed.example",
                1,
                &["1.2.3.4".parse().unwrap()],
                None
            )
            .unwrap()
            .0,
            honk_dns::outcome::OutcomeStatus::Rejected
        );
    }

    #[test]
    fn validate_geo_file_checks_bytes_without_mutating_global_data_dir() {
        let dir = tempfile::tempdir().unwrap();
        let site_path = dir.path().join("geosite.dat");
        let ip_path = dir.path().join("geoip.dat");
        std::fs::write(
            &site_path,
            geosite_dat(&[(
                "VALID",
                vec![
                    domain_msg(2, "example.com", &[]),
                    domain_msg(1, r"^api\.\d+\.test$", &[]),
                ],
            )]),
        )
        .unwrap();
        std::fs::write(&ip_path, geoip_dat(&[("CN", vec![(&[1, 2, 3, 0], 24)])])).unwrap();
        assert!(validate_geo_file(&site_path, true).is_ok());
        assert!(validate_geo_file(&ip_path, false).is_ok());

        // Missing file
        assert!(validate_geo_file(&dir.path().join("missing.dat"), true).is_err());

        // Empty file
        let empty = dir.path().join("empty.dat");
        std::fs::write(&empty, []).unwrap();
        assert!(validate_geo_file(&empty, true).is_err());
        assert!(validate_geo_file(&empty, false).is_err());

        // Invalid protobuf
        let garbage = dir.path().join("garbage.dat");
        std::fs::write(&garbage, [0xff, 0xff, 0xff, 0xff]).unwrap();
        assert!(validate_geo_file(&garbage, true).is_err());
        assert!(validate_geo_file(&garbage, false).is_err());

        // Invalid regex in geosite
        let bad_regex = dir.path().join("bad_regex.dat");
        std::fs::write(
            &bad_regex,
            geosite_dat(&[("BAD", vec![domain_msg(1, "[unclosed(", &[])])]),
        )
        .unwrap();
        let err = validate_geo_file(&bad_regex, true).unwrap_err();
        assert!(err.contains("regex"), "unexpected error: {err}");
    }
}
