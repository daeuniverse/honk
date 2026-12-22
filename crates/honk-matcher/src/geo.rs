use crate::domain::GeositeDomain;
use regex::Regex;
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
};

#[derive(Debug, thiserror::Error)]
pub enum GeoError {
    #[error("geosite domain missing value")]
    MissingValue,
    #[error("geosite attribute missing key")]
    MissingKey,
    #[error("CIDR missing ip")]
    MissingIp,
    #[error("CIDR missing prefix")]
    MissingPrefix,
    #[error("unexpected end of protobuf data")]
    End,
    #[error("varint overflow")]
    VarintOverflow,
    #[error("length-delimited field length overflows usize")]
    LengthOverflow,
    #[error("length-delimited field exceeds data")]
    LengthExceedsData,
    #[error("skip length overflows usize")]
    SkipOverflow,
    #[error("skip length exceeds data")]
    SkipExceedsData,
    #[error("unexpected end skipping 32-bit")]
    Truncated32,
    #[error("unexpected end skipping 64-bit")]
    Truncated64,
    #[error("invalid asset entry wire type")]
    EntryWire,
    #[error("unknown wire type {0}")]
    UnknownWire(u8),
    #[error("invalid ip length {0}")]
    IpLength(usize),
    #[error("CIDR prefix {0} out of range")]
    Prefix(u32),
    #[error("invalid geosite regex: {0}")]
    Regex(#[from] regex::Error),
    #[error(transparent)]
    Network(#[from] ipnet::PrefixLenError),
}

pub enum GeoDiagnostic<'a> {
    BadGeosite(&'a GeoError),
    BadGeoip(&'a GeoError),
    SkippedGeosite(&'a str, &'a GeoError),
    DuplicateGeosite(&'a str, usize),
    DuplicateGeoip(&'a str, usize),
    EmptyGeosite(&'a str),
    MissingGeosite(&'a str),
    EmptyGeoip(&'a str),
    MissingGeoip(&'a str),
    ExpandedGeoip(usize),
}

type GeoResult<T> = Result<T, GeoError>;

/// Assets index only requested categories, so unrelated regular expressions are never compiled.
pub struct GeoAssets {
    geosite: Option<HashMap<String, IndexedGeosite>>,
    geoip: Option<HashMap<String, Vec<ipnet::IpNet>>>,
    report: fn(GeoDiagnostic<'_>),
}

/// Decoded geosite category in the per-code index.
pub struct IndexedGeosite {
    domains: Vec<GeositeDomain>,
    /// Per-domain attribute keys (original case), parallel to `domains`.
    /// Decoded only when a referenced code selects this category with an
    /// `@attr` filter, so plain categories never pay the memory for it.
    attrs: Option<Vec<Vec<String>>>,
}

/// Only the first @ separates the category from the complete attribute key.
pub fn split_geosite_code(code: &str) -> (&str, Option<&str>) {
    code.split_once('@')
        .map_or((code, None), |(base, attr)| (base, Some(attr)))
}

impl GeoAssets {
    /// Runtime builds retain the usable index if the other asset is malformed.
    pub fn from_bytes(
        geosite: Option<&[u8]>,
        geosite_codes: &HashSet<String>,
        geoip: Option<&[u8]>,
        geoip_codes: &HashSet<String>,
        report: fn(GeoDiagnostic<'_>),
    ) -> Self {
        let geosite = geosite
            .filter(|_| !geosite_codes.is_empty())
            .and_then(|data| {
                parse_geosite_index(data, geosite_codes, false, report)
                    .inspect_err(|e| report(GeoDiagnostic::BadGeosite(e)))
                    .ok()
            });
        let geoip = geoip.filter(|_| !geoip_codes.is_empty()).and_then(|data| {
            parse_geoip_index(data, geoip_codes, report)
                .inspect_err(|e| report(GeoDiagnostic::BadGeoip(e)))
                .ok()
        });
        Self {
            geosite,
            geoip,
            report,
        }
    }

    /// Borrow entries for a trimmed, lowercased selector from this asset snapshot.
    pub fn geosite_entries<'a>(
        &'a self,
        code: &str,
    ) -> impl Iterator<Item = &'a GeositeDomain> + Clone {
        let (base, attr) = split_geosite_code(code);
        let category = self.geosite.as_ref().and_then(|index| index.get(base));
        let domains = category.map_or(&[][..], |cat| cat.domains.as_slice());
        let attrs = category.and_then(|cat| cat.attrs.as_deref());
        domains.iter().enumerate().filter_map(move |(i, domain)| {
            attr.is_none_or(|attr| {
                attrs.is_some_and(|rows| rows[i].iter().any(|key| key.eq_ignore_ascii_case(attr)))
            })
            .then_some(domain)
        })
    }

    pub(crate) fn report_empty_geosite(&self, code: &str) {
        (self.report)(if self.geosite.is_some() {
            GeoDiagnostic::EmptyGeosite(code)
        } else {
            GeoDiagnostic::MissingGeosite(code)
        });
    }

    #[cfg(test)]
    fn geosite_domains(&self, codes: &[String]) -> Vec<GeositeDomain> {
        let mut out = Vec::new();
        for code in codes {
            let code = super::domain::lowercase(code.trim());
            let before = out.len();
            out.extend(self.geosite_entries(&code).cloned());
            if out.len() == before {
                self.report_empty_geosite(&code);
            }
        }
        out
    }

    /// Expand geoip codes into CIDR nets. `private` is built in and never
    /// touches geoip.dat; other codes come from the shared index.
    pub fn geoip_nets(&self, codes: &[String]) -> Vec<ipnet::IpNet> {
        let mut nets = Vec::new();
        for code in codes {
            let code = code.trim();
            if code.eq_ignore_ascii_case("private") {
                const PRIVATE_CIDRS: &[&str] = &[
                    "0.0.0.0/8",
                    "10.0.0.0/8",
                    "100.64.0.0/10",
                    "127.0.0.0/8",
                    "169.254.0.0/16",
                    "172.16.0.0/12",
                    "192.0.0.0/24",
                    "192.0.2.0/24",
                    "192.88.99.0/24",
                    "192.168.0.0/16",
                    "198.18.0.0/15",
                    "198.51.100.0/24",
                    "203.0.113.0/24",
                    "224.0.0.0/4",
                    "240.0.0.0/4",
                    "255.255.255.255/32",
                    "::/128",
                    "::1/128",
                    "fc00::/7",
                    "fe80::/10",
                ];
                for cidr in PRIVATE_CIDRS {
                    if let Ok(net) = cidr.parse() {
                        nets.push(net);
                    }
                }
                continue;
            }
            match &self.geoip {
                Some(index) => {
                    let before = nets.len();
                    if let Some(v) = index.get(&code.to_lowercase()) {
                        nets.extend(v.iter().cloned());
                    }
                    if nets.len() == before {
                        (self.report)(GeoDiagnostic::EmptyGeoip(code));
                    }
                }
                None => {
                    (self.report)(GeoDiagnostic::MissingGeoip(code));
                }
            }
        }
        if !nets.is_empty() {
            (self.report)(GeoDiagnostic::ExpandedGeoip(nets.len()));
        }
        nets
    }
}

/// Parse geosite.dat once into a per-code index. Only codes in `codes`
/// (lowercased) have their domain entries decoded — in particular, regexes
/// are compiled at most once per Router build, and only for referenced codes.
/// Codes carrying an `@attr` selector index their base category with
/// per-entry attribute keys so expansion can filter on them.
pub fn parse_geosite_index(
    data: &[u8],
    codes: &HashSet<String>,
    strict: bool,
    report: fn(GeoDiagnostic<'_>),
) -> GeoResult<HashMap<String, IndexedGeosite>> {
    let mut bases: HashSet<String> = HashSet::with_capacity(codes.len());
    let mut attr_bases: HashSet<String> = HashSet::new();
    for c in codes {
        let normalized = c.trim().to_lowercase();
        let (base, attr) = split_geosite_code(&normalized);
        if attr.is_some() {
            attr_bases.insert(base.to_owned());
        }
        bases.insert(base.to_owned());
    }

    let mut decoder = ProtoDecoder::new(data);
    let mut index: HashMap<String, IndexedGeosite> = HashMap::new();

    while !decoder.is_empty() {
        let (tag, wire) = decoder.read_tag()?;
        if tag != 1 {
            decoder.skip_field(wire)?;
            continue;
        }
        let entry = decoder.read_len_delimited()?;
        let (code, raw_domains) = split_entry(entry)?;
        let Some(code) = code else { continue };
        let code = code.to_lowercase();
        if !bases.contains(&code) {
            continue;
        }
        let keep_attrs = attr_bases.contains(&code);
        let mut domains = Vec::with_capacity(raw_domains.len());
        let mut attrs = keep_attrs.then(|| Vec::with_capacity(raw_domains.len()));
        for raw in raw_domains {
            match parse_geosite_domain(raw) {
                Ok(Some((d, keys))) => {
                    domains.push(d);
                    if let Some(attrs) = &mut attrs {
                        attrs.push(keys);
                    }
                }
                Ok(None) => {}
                Err(error) if strict => return Err(error),
                Err(e) => {
                    report(GeoDiagnostic::SkippedGeosite(&code, &e));
                }
            }
        }
        if let Some(previous) = index.insert(code.clone(), IndexedGeosite { domains, attrs }) {
            report(GeoDiagnostic::DuplicateGeosite(
                &code,
                previous.domains.len(),
            ));
        }
    }

    Ok(index)
}

/// Both asset formats use field 1 for the category and field 2 for repeated items.
fn split_entry(data: &[u8]) -> GeoResult<(Option<String>, Vec<&[u8]>)> {
    let mut decoder = ProtoDecoder::new(data);
    let mut country_code: Option<String> = None;
    let mut items = Vec::new();

    while !decoder.is_empty() {
        let (tag, wire) = decoder.read_tag()?;
        match tag {
            1 => {
                country_code =
                    Some(String::from_utf8_lossy(decoder.read_len_delimited()?).to_string());
            }
            2 => items.push(decoder.read_len_delimited()?),
            _ => decoder.skip_field(wire)?,
        }
    }

    Ok((country_code, items))
}

/// Decode one geosite Domain message into its matcher plus attribute keys
/// (tag 3, v2ray `Domain_Attribute`; only the key matters for routing —
/// dae filters `category@attr` by key presence, case-insensitively).
fn parse_geosite_domain(data: &[u8]) -> GeoResult<Option<(GeositeDomain, Vec<String>)>> {
    let mut decoder = ProtoDecoder::new(data);
    let mut dtype: Option<i32> = None;
    let mut value: Option<String> = None;
    let mut attrs = Vec::new();

    while !decoder.is_empty() {
        let (tag, wire) = decoder.read_tag()?;
        match tag {
            1 => dtype = Some(decoder.read_varint()? as i32),
            2 => value = Some(String::from_utf8_lossy(decoder.read_len_delimited()?).to_string()),
            3 => attrs.push(parse_domain_attribute(decoder.read_len_delimited()?)?.0),
            _ => decoder.skip_field(wire)?,
        }
    }

    let value = value.ok_or(GeoError::MissingValue)?;
    let domain = match dtype {
        Some(0) => GeositeDomain::Keyword(value),
        Some(1) => GeositeDomain::Regex(Regex::new(&value)?),
        Some(2) => GeositeDomain::Domain(value),
        Some(3) => GeositeDomain::Full(value),
        _ => return Ok(None),
    };
    Ok(Some((domain, attrs)))
}

/// v2ray `Domain_Attribute { string key = 1; bool bool_value = 2; int64
/// typed_value = 3 }` — returns the key and the bool value when present.
fn parse_domain_attribute(data: &[u8]) -> GeoResult<(String, Option<bool>)> {
    let mut decoder = ProtoDecoder::new(data);
    let mut key: Option<String> = None;
    let mut bool_value: Option<bool> = None;

    while !decoder.is_empty() {
        let (tag, wire) = decoder.read_tag()?;
        match tag {
            1 => key = Some(String::from_utf8_lossy(decoder.read_len_delimited()?).to_string()),
            2 => bool_value = Some(decoder.read_varint()? != 0),
            _ => decoder.skip_field(wire)?,
        }
    }

    let key = key.ok_or(GeoError::MissingKey)?;
    Ok((key, bool_value))
}
/// Parse geoip.dat once into a per-code index. Only codes in `codes`
/// (lowercased) have their CIDR entries decoded.
pub fn parse_geoip_index(
    data: &[u8],
    codes: &HashSet<String>,
    report: fn(GeoDiagnostic<'_>),
) -> GeoResult<HashMap<String, Vec<ipnet::IpNet>>> {
    let mut decoder = ProtoDecoder::new(data);
    let mut index: HashMap<String, Vec<ipnet::IpNet>> = HashMap::new();

    // GeoIPList has only field 1 (repeated GeoIP entry).
    while !decoder.is_empty() {
        let (tag, wire) = decoder.read_tag()?;
        if tag != 1 {
            decoder.skip_field(wire)?;
            continue;
        }
        let entry = decoder.read_len_delimited()?;
        if let Some((code, entry_nets)) = parse_geoip_entry(entry, codes)?
            && let Some(previous) = index.insert(code.clone(), entry_nets)
        {
            report(GeoDiagnostic::DuplicateGeoip(&code, previous.len()));
        }
    }

    Ok(index)
}

fn parse_geoip_entry(
    data: &[u8],
    codes: &HashSet<String>,
) -> GeoResult<Option<(String, Vec<ipnet::IpNet>)>> {
    let (country_code, raw_cidrs) = split_entry(data)?;
    let Some(code) = country_code.map(|s| s.to_lowercase()) else {
        return Ok(None);
    };
    if !codes.contains(&code) {
        return Ok(None);
    }
    let mut cidrs = Vec::with_capacity(raw_cidrs.len());
    for raw in raw_cidrs {
        if let Some(net) = parse_cidr(raw)? {
            cidrs.push(net);
        }
    }
    Ok(Some((code, cidrs)))
}

fn parse_cidr(data: &[u8]) -> GeoResult<Option<ipnet::IpNet>> {
    let mut decoder = ProtoDecoder::new(data);
    let mut ip_bytes: Option<&[u8]> = None;
    let mut prefix: Option<u32> = None;

    while !decoder.is_empty() {
        let (tag, wire) = decoder.read_tag()?;
        match tag {
            1 => ip_bytes = Some(decoder.read_len_delimited()?),
            2 => prefix = Some(decoder.read_varint()? as u32),
            _ => decoder.skip_field(wire)?,
        }
    }

    let ip_bytes = ip_bytes.ok_or(GeoError::MissingIp)?;
    let prefix = prefix.ok_or(GeoError::MissingPrefix)?;
    let ip: IpAddr = match ip_bytes.len() {
        4 => std::net::Ipv4Addr::new(ip_bytes[0], ip_bytes[1], ip_bytes[2], ip_bytes[3]).into(),
        16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(ip_bytes);
            std::net::Ipv6Addr::from(octets).into()
        }
        _ => return Err(GeoError::IpLength(ip_bytes.len())),
    };
    let prefix_u8 = prefix.try_into().map_err(|_| GeoError::Prefix(prefix))?;
    let net = ipnet::IpNet::new(ip, prefix_u8)?;
    // Skip default routes: they would match every destination and shadow real rules.
    if net.prefix_len() == 0 {
        return Ok(None);
    }
    Ok(Some(net))
}

struct ProtoDecoder<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ProtoDecoder<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn read_byte(&mut self) -> GeoResult<u8> {
        if self.pos >= self.data.len() {
            return Err(GeoError::End);
        }
        let b = self.data[self.pos];
        self.pos += 1;
        Ok(b)
    }

    fn read_varint(&mut self) -> GeoResult<u64> {
        let mut value: u64 = 0;
        let mut shift = 0;
        loop {
            let b = self.read_byte()?;
            value |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                return Ok(value);
            }
            shift += 7;
            if shift > 63 {
                return Err(GeoError::VarintOverflow);
            }
            // The tenth byte is shifted by 63, so anything above bit 0 leaves u64 and would be
            // silently dropped — a 2^64 length would arrive downstream as a small value.
            if shift == 63 {
                let next = *self.data.get(self.pos).ok_or(GeoError::End)?;
                if next & 0x7f > 1 {
                    return Err(GeoError::VarintOverflow);
                }
            }
        }
    }

    fn read_tag(&mut self) -> GeoResult<(u32, u8)> {
        let tag = self.read_varint()?;
        let field_number = (tag >> 3) as u32;
        let wire_type = (tag & 0x7) as u8;
        Ok((field_number, wire_type))
    }

    fn read_len_delimited(&mut self) -> GeoResult<&'a [u8]> {
        let len = usize::try_from(self.read_varint()?).map_err(|_| GeoError::LengthOverflow)?;
        let Some(end) = self
            .pos
            .checked_add(len)
            .filter(|end| *end <= self.data.len())
        else {
            return Err(GeoError::LengthExceedsData);
        };
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn skip_field(&mut self, wire_type: u8) -> GeoResult<()> {
        match wire_type {
            0 => {
                // varint
                self.read_varint()?;
            }
            2 => {
                // length-delimited
                let len =
                    usize::try_from(self.read_varint()?).map_err(|_| GeoError::SkipOverflow)?;
                let Some(end) = self
                    .pos
                    .checked_add(len)
                    .filter(|end| *end <= self.data.len())
                else {
                    return Err(GeoError::SkipExceedsData);
                };
                self.pos = end;
            }
            5 => {
                // 32-bit
                if self.pos + 4 > self.data.len() {
                    return Err(GeoError::Truncated32);
                }
                self.pos += 4;
            }
            1 => {
                // 64-bit
                if self.pos + 8 > self.data.len() {
                    return Err(GeoError::Truncated64);
                }
                self.pos += 8;
            }
            _ => return Err(GeoError::UnknownWire(wire_type)),
        }
        Ok(())
    }
}

pub fn validate_geosite(bytes: &[u8]) -> GeoResult<usize> {
    validate_entries(bytes, |domain| parse_geosite_domain(domain).map(|_| ()))
}

pub fn validate_geoip(bytes: &[u8]) -> GeoResult<usize> {
    validate_entries(bytes, |cidr| parse_cidr(cidr).map(|_| ()))
}

fn validate_entries(bytes: &[u8], validate: impl Fn(&[u8]) -> GeoResult<()>) -> GeoResult<usize> {
    let mut decoder = ProtoDecoder::new(bytes);
    let mut categories = 0;
    while !decoder.is_empty() {
        let (tag, wire) = decoder.read_tag()?;
        if tag != 1 {
            decoder.skip_field(wire)?;
            continue;
        }
        if wire != 2 {
            return Err(GeoError::EntryWire);
        }
        let (code, items) = split_entry(decoder.read_len_delimited()?)?;
        for item in items {
            validate(item)?;
        }
        if code.is_some_and(|c| !c.is_empty()) {
            categories += 1;
        }
    }
    Ok(categories)
}

/// Wire type of a decoded geosite domain entry (v2ray `Domain.Type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeositeKind {
    Keyword,
    Regex,
    Domain,
    Full,
}

impl GeositeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Keyword => "keyword",
            Self::Regex => "regexp",
            Self::Domain => "domain",
            Self::Full => "full",
        }
    }
}

/// One decoded geosite domain entry; `value` is kept verbatim (regexes are
/// compiled only on demand by tool lookups).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeositeEntry {
    pub kind: GeositeKind,
    pub value: String,
    /// `@attr` names from the v2ray geosite `Domain.attribute` field;
    /// `!name` marks an attribute whose bool_value is explicitly false.
    pub attrs: Vec<String>,
}

/// A geosite.dat category with its decoded entries.
#[derive(Debug, Clone)]
pub struct GeositeCategory {
    pub code: String,
    pub entries: Vec<GeositeEntry>,
}

pub fn parse_geosite_full(data: &[u8]) -> GeoResult<Vec<GeositeCategory>> {
    let mut decoder = ProtoDecoder::new(data);
    let mut out = Vec::new();

    while !decoder.is_empty() {
        let (tag, wire) = decoder.read_tag()?;
        if tag != 1 {
            decoder.skip_field(wire)?;
            continue;
        }
        let entry = decoder.read_len_delimited()?;
        let (code, raw_domains) = split_entry(entry)?;
        let Some(code) = code else { continue };
        let mut entries = Vec::with_capacity(raw_domains.len());
        for raw in raw_domains {
            if let Some(e) = parse_geosite_domain_scanned(raw)? {
                entries.push(e);
            }
        }
        out.push(GeositeCategory { code, entries });
    }

    Ok(out)
}

/// Decode one geosite Domain message for tooling, keeping the raw value and
/// display-decorated attributes (`!name` marks an explicitly-false bool).
fn parse_geosite_domain_scanned(data: &[u8]) -> GeoResult<Option<GeositeEntry>> {
    let mut decoder = ProtoDecoder::new(data);
    let mut dtype: Option<i32> = None;
    let mut value: Option<String> = None;
    let mut attrs = Vec::new();

    while !decoder.is_empty() {
        let (tag, wire) = decoder.read_tag()?;
        match tag {
            1 => dtype = Some(decoder.read_varint()? as i32),
            2 => value = Some(String::from_utf8_lossy(decoder.read_len_delimited()?).to_string()),
            3 => {
                let (key, bool_value) = parse_domain_attribute(decoder.read_len_delimited()?)?;
                attrs.push(match bool_value {
                    Some(false) => format!("!{key}"),
                    _ => key,
                });
            }
            _ => decoder.skip_field(wire)?,
        }
    }

    let value = value.ok_or(GeoError::MissingValue)?;
    let kind = match dtype {
        Some(0) => GeositeKind::Keyword,
        Some(1) => GeositeKind::Regex,
        Some(2) => GeositeKind::Domain,
        Some(3) => GeositeKind::Full,
        _ => return Ok(None),
    };
    Ok(Some(GeositeEntry { kind, value, attrs }))
}

/// A geoip.dat code with its decoded CIDRs.
#[derive(Debug, Clone)]
pub struct GeoipCategory {
    pub code: String,
    pub cidrs: Vec<ipnet::IpNet>,
}

pub fn parse_geoip_full(data: &[u8]) -> GeoResult<Vec<GeoipCategory>> {
    let mut decoder = ProtoDecoder::new(data);
    let mut out = Vec::new();

    while !decoder.is_empty() {
        let (tag, wire) = decoder.read_tag()?;
        if tag != 1 {
            decoder.skip_field(wire)?;
            continue;
        }
        let entry = decoder.read_len_delimited()?;
        let (code, raw_cidrs) = split_entry(entry)?;
        let Some(code) = code else { continue };
        let mut cidrs = Vec::with_capacity(raw_cidrs.len());
        for raw in raw_cidrs {
            if let Some(net) = parse_cidr(raw)? {
                cidrs.push(net);
            }
        }
        out.push(GeoipCategory { code, cidrs });
    }

    Ok(out)
}

#[cfg(test)]
mod tests;
