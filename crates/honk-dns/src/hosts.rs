use crate::query::{QueryContext, parse_name_into};
use crate::response::{append_edns, response_prefix};
use anyhow::Context;
use regex::Regex;
use std::{collections::HashMap, io, net::IpAddr};

const HOSTS_TTL_SECS: u32 = 60;
/// Maximum followed aliases; loops are rejected separately.
const MAX_ALIAS_DEPTH: usize = 8;

#[derive(Debug, Default)]
pub struct HostsTable {
    entries: HashMap<String, HostsTarget>,
    rules: Vec<HostsRule>,
    /// Lets node-host lookups decline without normalizing the host when no
    /// rule is an alias.
    has_aliases: bool,
}

#[derive(Debug, PartialEq)]
pub(crate) enum HostsTarget {
    Addresses(Vec<IpAddr>),
    Alias(String),
}

/// Where a hosts alias sends a node server host.
#[derive(Debug, PartialEq, Eq)]
pub enum NodeHostAlias {
    Addresses(Vec<IpAddr>),
    Name(String),
}

#[derive(Debug)]
struct HostsRule {
    matcher: HostsMatcher,
    target: HostsTarget,
}

#[derive(Debug)]
enum HostsMatcher {
    Domain(String),
    Keyword(String),
    Regexp(String, Regex),
}

impl HostsMatcher {
    fn same_pattern(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Domain(left), Self::Domain(right))
            | (Self::Keyword(left), Self::Keyword(right))
            | (Self::Regexp(left, _), Self::Regexp(right, _)) => left == right,
            _ => false,
        }
    }
}

impl std::fmt::Display for HostsMatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Domain(suffix) => write!(f, "domain:{suffix}"),
            Self::Keyword(keyword) => write!(f, "keyword:{keyword}"),
            Self::Regexp(pattern, _) => write!(f, "regexp:{pattern}"),
        }
    }
}

#[derive(Debug, thiserror::Error)]
enum AliasChainError {
    #[error("loops")]
    Loop,
    #[error("is longer than {} aliases", MAX_ALIAS_DEPTH)]
    TooLong,
}

impl HostsTable {
    pub fn from_texts<'a>(sources: impl IntoIterator<Item = (bool, &'a str)>) -> io::Result<Self> {
        let mut table = Self::default();
        for (rules, text) in sources {
            table.merge(if rules {
                Self::parse_rules(text)?
            } else {
                Self::parse(text)
            });
        }
        table.check_alias_chains()?;
        Ok(table)
    }

    fn merge(&mut self, other: Self) {
        self.entries.extend(other.entries);
        for rule in other.rules {
            self.insert_rule(rule.matcher, rule.target);
        }
        self.has_aliases = self.contains_alias();
    }

    fn contains_alias(&self) -> bool {
        self.entries
            .values()
            .chain(self.rules.iter().map(|rule| &rule.target))
            .any(|target| matches!(target, HostsTarget::Alias(_)))
    }

    /// Every lookup's chain continues through the chain of some alias target,
    /// so bounding those here leaves the query-time bound as a defence only.
    fn check_alias_chains(&self) -> io::Result<()> {
        if !self.has_aliases {
            return Ok(());
        }
        let invalid = |matcher: &dyn std::fmt::Display, first: &str, error: AliasChainError| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid hosts alias {matcher} -> {first}: the chain {error}"),
            )
        };
        for (name, target) in &self.entries {
            if let HostsTarget::Alias(first) = target {
                self.follow_aliases(first)
                    .map_err(|error| invalid(&format_args!("full:{name}"), first, error))?;
            }
        }
        for rule in &self.rules {
            if let HostsTarget::Alias(first) = &rule.target {
                self.follow_aliases(first)
                    .map_err(|error| invalid(&rule.matcher, first, error))?;
            }
        }
        Ok(())
    }

    fn parse(contents: &str) -> Self {
        let mut entries = HashMap::new();
        for line in contents.lines() {
            let fields = line
                .split_once('#')
                .map_or(line, |(record, _)| record)
                .split_whitespace();
            let mut fields = fields;
            let Some(address) = fields.next().and_then(|value| value.parse::<IpAddr>().ok()) else {
                continue;
            };
            for hostname in fields {
                let hostname = normalize_hostname(hostname);
                if hostname.is_empty() {
                    continue;
                }
                if let HostsTarget::Addresses(addresses) = entries
                    .entry(hostname)
                    .or_insert_with(|| HostsTarget::Addresses(Vec::new()))
                    && !addresses.contains(&address)
                {
                    addresses.push(address);
                }
            }
        }
        Self {
            entries,
            rules: Vec::new(),
            has_aliases: false,
        }
    }

    fn parse_rules(contents: &str) -> io::Result<Self> {
        let mut hosts = Self::default();
        for (index, line) in contents.lines().enumerate() {
            let record = line
                .split_once('#')
                .map_or(line, |(record, _)| record)
                .trim();
            if record.is_empty() {
                continue;
            }

            let line_number = index + 1;
            let mut fields = record.split_whitespace();
            let matcher = fields.next().expect("non-empty hosts rule");
            let target = parse_target(fields, line_number)?;

            if let Some(value) = matcher.strip_prefix("domain:") {
                hosts.insert_rule(
                    HostsMatcher::Domain(normalize_rule_name(value, line_number)?),
                    target,
                );
            } else if let Some(value) = matcher.strip_prefix("keyword:") {
                hosts.insert_rule(
                    HostsMatcher::Keyword(normalize_rule_name(value, line_number)?),
                    target,
                );
            } else if let Some(value) = matcher.strip_prefix("regexp:") {
                let regex = Regex::new(value).map_err(|error| {
                    invalid_rule(line_number, format!("invalid regexp {value:?}: {error}"))
                })?;
                hosts.insert_rule(HostsMatcher::Regexp(value.to_owned(), regex), target);
            } else {
                let value = matcher.strip_prefix("full:").unwrap_or(matcher);
                let name = normalize_rule_name(value, line_number)?;
                if matches!(&target, HostsTarget::Alias(alias) if *alias == name) {
                    return Err(invalid_rule(line_number, "alias names itself"));
                }
                hosts.entries.insert(name, target);
            }
        }
        hosts.has_aliases = hosts.contains_alias();
        Ok(hosts)
    }

    fn insert_rule(&mut self, matcher: HostsMatcher, target: HostsTarget) {
        if let Some(rule) = self
            .rules
            .iter_mut()
            .find(|rule| rule.matcher.same_pattern(&matcher))
        {
            rule.target = target;
        } else {
            self.rules.push(HostsRule { matcher, target });
        }
    }

    pub(crate) fn target_for(&self, domain: &str) -> Option<&HostsTarget> {
        if let Some(target) = self.entries.get(domain) {
            return Some(target);
        }

        // ponytail: pattern rules stay linear until real hosts files make this visible in profiles.
        if let Some(rule) = self
            .rules
            .iter()
            .filter(|rule| {
                matches!(
                    &rule.matcher,
                    HostsMatcher::Domain(suffix) if domain_matches(domain, suffix)
                )
            })
            .max_by_key(|rule| match &rule.matcher {
                HostsMatcher::Domain(suffix) => suffix.len(),
                _ => 0,
            })
        {
            return Some(&rule.target);
        }
        if let Some(rule) = self.rules.iter().find(|rule| {
            matches!(&rule.matcher, HostsMatcher::Regexp(_, regex) if regex.is_match(domain))
        }) {
            return Some(&rule.target);
        }
        self.rules.iter().find_map(|rule| match &rule.matcher {
            HostsMatcher::Keyword(keyword) if domain.contains(keyword) => Some(&rule.target),
            _ => None,
        })
    }

    pub(crate) fn alias_chain<'h>(
        &'h self,
        domain: &str,
        first: &'h str,
    ) -> anyhow::Result<Vec<&'h str>> {
        self.follow_aliases(first)
            .map_err(|error| anyhow::anyhow!("hosts alias chain from {domain} {error}"))
    }

    fn follow_aliases<'h>(&'h self, first: &'h str) -> Result<Vec<&'h str>, AliasChainError> {
        let mut chain = vec![first];
        while let Some(HostsTarget::Alias(next)) = self.target_for(chain[chain.len() - 1]) {
            if chain.contains(&next.as_str()) {
                return Err(AliasChainError::Loop);
            }
            if chain.len() == MAX_ALIAS_DEPTH {
                return Err(AliasChainError::TooLong);
            }
            chain.push(next);
        }
        Ok(chain)
    }
}

/// A rule's targets: addresses, or exactly one domain name as an alias.
fn parse_target<'a>(
    mut values: impl Iterator<Item = &'a str>,
    line: usize,
) -> io::Result<HostsTarget> {
    let Some(first) = values.next() else {
        return Err(invalid_rule(line, "rule contains no IP address or alias"));
    };
    let Ok(address) = first.parse::<IpAddr>() else {
        let alias = normalize_hostname(first);
        if !is_hostname(&alias) {
            return Err(invalid_rule(line, format!("invalid IP or alias {first:?}")));
        }
        if values.next().is_some() {
            return Err(invalid_rule(
                line,
                format!("alias {first:?} must be the only target"),
            ));
        }
        return Ok(HostsTarget::Alias(alias));
    };
    let mut addresses = Vec::new();
    addresses.push(address);
    for value in values {
        let address = value
            .parse::<IpAddr>()
            .map_err(|error| invalid_rule(line, format!("invalid IP {value:?}: {error}")))?;
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    }
    Ok(HostsTarget::Addresses(addresses))
}

/// Whether `name` can be an alias target. A last label of digits only is a
/// mistyped IPv4 address, not a name.
fn is_hostname(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
        && !name
            .rsplit('.')
            .next()
            .is_some_and(|label| label.bytes().all(|byte| byte.is_ascii_digit()))
}

fn normalize_rule_name(value: &str, line: usize) -> io::Result<String> {
    let value = normalize_hostname(value);
    if value.is_empty() {
        Err(invalid_rule(line, "empty matcher"))
    } else {
        Ok(value)
    }
}

fn invalid_rule(line: usize, reason: impl std::fmt::Display) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("invalid hosts rule on line {line}: {reason}"),
    )
}

fn domain_matches(domain: &str, suffix: &str) -> bool {
    domain == suffix
        || domain
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn normalize_hostname(hostname: &str) -> String {
    let mut hostname = hostname.trim_end_matches('.').to_owned();
    hostname.make_ascii_lowercase();
    hostname
}

impl HostsTable {
    /// Follow a hosts alias for a node server host. Direct address matches
    /// do not claim the original host; an alias may end at an address entry.
    pub fn has_aliases(&self) -> bool {
        self.has_aliases
    }

    pub fn is_alias(&self, domain: &str) -> bool {
        self.has_aliases && matches!(self.target_for(domain), Some(HostsTarget::Alias(_)))
    }

    pub fn node_host_alias(&self, host: &str) -> anyhow::Result<Option<NodeHostAlias>> {
        if !self.has_aliases {
            return Ok(None);
        }
        let Some(HostsTarget::Alias(first)) = self.target_for(host) else {
            return Ok(None);
        };
        let target = *self
            .alias_chain(host, first)?
            .last()
            .expect("an alias chain names its target");
        Ok(Some(match self.target_for(target) {
            Some(HostsTarget::Addresses(addresses)) => NodeHostAlias::Addresses(addresses.clone()),
            _ => NodeHostAlias::Name(target.to_owned()),
        }))
    }
}

pub(crate) fn retarget_query(
    raw_query: &[u8],
    query: &QueryContext,
    target: &str,
) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(
        raw_query[4..10] == [0, 1, 0, 0, 0, 0] && matches!(&raw_query[10..12], [0, 0] | [0, 1]),
        "unsupported hosts alias query sections"
    );
    let question_end = query
        .question_offsets()
        .context("hosts alias query has no question")?
        .end();
    let opt_fields = if raw_query[10..12] == [0, 1] {
        let mut name = [0; 255];
        let (length, fields) = parse_name_into(raw_query, question_end, &mut name)?;
        anyhow::ensure!(
            name[..length] == [0] && raw_query[fields..fields + 2] == [0, 41],
            "unsupported hosts alias query additional record"
        );
        Some(fields)
    } else {
        None
    };
    let mut retargeted = Vec::with_capacity(raw_query.len() + target.len() + 2);
    retargeted.extend_from_slice(&raw_query[..12]);
    append_name(&mut retargeted, target);
    retargeted.extend_from_slice(&raw_query[question_end - 4..question_end]);
    if let Some(fields) = opt_fields {
        // The old root owner may be compressed into the replaced question.
        retargeted.push(0);
        retargeted.extend_from_slice(&raw_query[fields..]);
    }
    Ok(retargeted)
}

/// RFC 6604: the RCODE describes the last name in the chain, so a target
/// NXDOMAIN still carries the CNAME records of the names that do exist. Any
/// other failure code is passed through without records.
pub(crate) fn alias_response(
    raw_query: &[u8],
    query: &QueryContext,
    chain: &[&str],
    target: &[u8],
) -> anyhow::Result<Vec<u8>> {
    let rcode = crate::response::response_rcode(target)?;
    let rcode = if rcode > 15 && query.edns().is_none() {
        2
    } else {
        rcode
    };
    let (mut response, question_name) = response_prefix(
        raw_query,
        query,
        (rcode & 0x0f) as u8,
        target.len().saturating_add(chain.len() * 64),
    );
    if crate::response::is_truncated(target) {
        response[2] |= 0x02;
    }
    if matches!(rcode, 0 | 3) {
        let qtype = query.qtype().map_or(0, |qtype| qtype.get());
        let mut owner = None;
        for &name in chain {
            match owner {
                Some(owner) => append_name(&mut response, owner),
                None => response.extend_from_slice(&question_name),
            }
            response.extend_from_slice(&5u16.to_be_bytes());
            response.extend_from_slice(&1u16.to_be_bytes());
            response.extend_from_slice(&HOSTS_TTL_SECS.to_be_bytes());
            response.extend_from_slice(&(name.len() as u16 + 2).to_be_bytes());
            append_name(&mut response, name);
            owner = Some(name);
        }
        let answers = chain.len() as u16 + copy_answers(&mut response, target, qtype)?;
        response[6..8].copy_from_slice(&answers.to_be_bytes());
    }
    append_edns(&mut response, query, rcode);
    Ok(response)
}

/// Append the target's CNAME and `qtype` answer records with every name
/// expanded, since compression pointers only make sense in their own message.
fn copy_answers(response: &mut Vec<u8>, target: &[u8], qtype: u16) -> anyhow::Result<u16> {
    let header = target.get(..12).context("truncated alias target header")?;
    let questions = u16::from_be_bytes([header[4], header[5]]);
    let answers = u16::from_be_bytes([header[6], header[7]]);
    let mut cursor = 12;
    for _ in 0..questions {
        anyhow::ensure!(
            crate::wire::skip_dns_name(target, &mut cursor),
            "malformed alias target question"
        );
        cursor += 4;
    }
    let mut copied = 0u16;
    let mut name = [0; 255];
    for _ in 0..answers {
        let (owner_length, fields) = parse_name_into(target, cursor, &mut name)?;
        let fixed = target
            .get(fields..fields + 10)
            .context("truncated alias target record")?;
        let record_type = u16::from_be_bytes([fixed[0], fixed[1]]);
        let rdata_start = fields + 10;
        let rdata_end = rdata_start + usize::from(u16::from_be_bytes([fixed[8], fixed[9]]));
        let rdata = target
            .get(rdata_start..rdata_end)
            .context("truncated alias target RDATA")?;
        cursor = rdata_end;
        if record_type == 5 {
            let mut alias = [0; 255];
            let (alias_length, encoded_end) = parse_name_into(target, rdata_start, &mut alias)?;
            anyhow::ensure!(
                encoded_end == rdata_end,
                "malformed alias target CNAME RDATA"
            );
            response.extend_from_slice(&name[..owner_length]);
            response.extend_from_slice(&fixed[..8]);
            response.extend_from_slice(&(alias_length as u16).to_be_bytes());
            response.extend_from_slice(&alias[..alias_length]);
        } else if record_type == qtype {
            response.extend_from_slice(&name[..owner_length]);
            response.extend_from_slice(fixed);
            response.extend_from_slice(rdata);
        } else {
            continue;
        }
        copied += 1;
        if copied == u16::MAX - MAX_ALIAS_DEPTH as u16 {
            break;
        }
    }
    Ok(copied)
}

/// `name` is a validated hostname, so every label fits its length byte.
fn append_name(wire: &mut Vec<u8>, name: &str) {
    for label in name.split('.') {
        wire.push(label.len() as u8);
        wire.extend_from_slice(label.as_bytes());
    }
    wire.push(0);
}

#[cfg(test)]
mod tests;
