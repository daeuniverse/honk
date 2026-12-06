use super::*;

impl GeoRequirements {
    /// The sorted category names `kind` must contain, without attribute selectors.
    pub(crate) fn codes(&self, kind: &str) -> Vec<String> {
        let mut codes: Vec<String> = match kind {
            "geosite" => self
                .geosite_codes
                .iter()
                .map(|code| split_geosite_code(code).0)
                .collect(),
            "geoip" => self.geoip_codes.iter().cloned().collect(),
            _ => Vec::new(),
        };
        codes.sort();
        codes.dedup();
        codes
    }
}

impl GeoSourceSet {
    pub(crate) fn capture_for_admission(
        requirements: &GeoRequirements,
        data_dir: &std::path::Path,
        mut read: impl FnMut(&'static str, &std::path::Path) -> std::io::Result<Arc<[u8]>>,
    ) -> std::io::Result<Self> {
        let mut capture = |required: bool, kind: &'static str, name: &str| {
            if !required {
                return Ok(GeoSource::Unused);
            }
            let path = find_dat_from(name, data_dir)
                .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))?;
            read(kind, &path)
                .map(|bytes| GeoSource::captured(bytes).with_metadata(Some(path), None))
        };
        let geosite = capture(
            !requirements.geosite_codes.is_empty(),
            "geosite",
            "geosite.dat",
        )?;
        let geoip = capture(!requirements.geoip_codes.is_empty(), "geoip", "geoip.dat")?;
        Ok(Self::from_sources(geosite, geoip))
    }

    pub(crate) fn from_assets(
        requirements: &GeoRequirements,
        assets: Vec<(GeoAssetSnapshot, Arc<[u8]>)>,
    ) -> std::io::Result<Self> {
        let mut geosite = GeoSource::Unused;
        let mut geoip = GeoSource::Unused;
        for (snapshot, bytes) in assets {
            let source = match snapshot.kind {
                "geosite" => &mut geosite,
                "geoip" => &mut geoip,
                _ => return Err(std::io::ErrorKind::InvalidData.into()),
            };
            if !matches!(source, GeoSource::Unused) {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
            validate_downloaded_asset(snapshot.kind, &bytes)
                .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData))?;
            let captured = GeoSource::captured(bytes);
            let actual = captured.snapshot(snapshot.kind).expect("captured bytes");
            if actual.sha256 != snapshot.sha256 || actual.size_bytes != snapshot.size_bytes {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
            *source = captured.with_metadata(snapshot.path, snapshot.modified_at);
        }
        let sources = Self::from_sources(geosite, geoip);
        sources.validate(requirements)?;
        sources.contain(requirements)?;
        Ok(sources)
    }

    /// A replacement file must define every category the configuration uses:
    /// a missing one would silently turn its rules into never-matching ones.
    fn contain(&self, requirements: &GeoRequirements) -> std::io::Result<()> {
        let missing = || std::io::Error::from(std::io::ErrorKind::InvalidData);
        if let Some(bytes) = self.geosite.bytes() {
            let index = parse_geosite_index_inner(bytes, &requirements.geosite_codes, true)
                .map_err(|_| missing())?;
            if requirements
                .codes("geosite")
                .iter()
                .any(|code| !index.contains_key(code))
            {
                return Err(missing());
            }
        }
        if let Some(bytes) = self.geoip.bytes() {
            let index =
                parse_geoip_index(bytes, &requirements.geoip_codes).map_err(|_| missing())?;
            if requirements
                .geoip_codes
                .iter()
                .any(|code| !index.contains_key(code))
            {
                return Err(missing());
            }
        }
        Ok(())
    }

    pub(crate) fn validate(&self, requirements: &GeoRequirements) -> std::io::Result<()> {
        let invalid = |_| std::io::Error::from(std::io::ErrorKind::InvalidData);
        if !requirements.geosite_codes.is_empty() {
            let bytes = self.geosite.bytes().ok_or(std::io::ErrorKind::NotFound)?;
            parse_geosite_index_inner(bytes, &requirements.geosite_codes, true).map_err(invalid)?;
        }
        if !requirements.geoip_codes.is_empty() {
            let bytes = self.geoip.bytes().ok_or(std::io::ErrorKind::NotFound)?;
            parse_geoip_index(bytes, &requirements.geoip_codes).map_err(invalid)?;
        }
        Ok(())
    }
}

fn validate_downloaded_asset(kind: &str, bytes: &[u8]) -> anyhow::Result<()> {
    let mut decoder = ProtoDecoder::new(bytes);
    while !decoder.is_empty() {
        let (tag, wire) = decoder.read_tag()?;
        if tag != 1 {
            decoder.skip_field(wire)?;
            continue;
        }
        anyhow::ensure!(wire == 2, "invalid asset entry wire type");
        let entry = decoder.read_len_delimited()?;
        if kind == "geosite" {
            let (_, domains) = split_geosite_entry(entry)?;
            for domain in domains {
                parse_geosite_domain(domain)?;
            }
        } else {
            let (_, cidrs) = split_geoip_entry(entry)?;
            for cidr in cidrs {
                parse_cidr(cidr)?;
            }
        }
    }
    Ok(())
}
