use honk_config::types::DnsProtocol;
use std::net::IpAddr;

pub const DEFAULT_DOH_PATH: &str = "/dns-query";

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ParsedEndpoint {
    pub host: String,
    pub port: u16,
    pub path: String,
    pub sni: String,
}

pub fn parse_endpoint(
    address: &str,
    protocol: DnsProtocol,
    tls_server_name: Option<&str>,
) -> anyhow::Result<ParsedEndpoint> {
    let address = address.trim();
    if address.is_empty() {
        anyhow::bail!("empty DNS upstream address");
    }

    let (hostport, path_raw) = split_hostport_path(address);
    let (host, port_opt) = split_host_port(hostport)?;

    let default_port = default_port(protocol);
    let port = port_opt.unwrap_or(default_port);

    let path = match protocol {
        DnsProtocol::Https | DnsProtocol::H3 => normalize_path(path_raw),
        _ => String::new(),
    };

    let sni = tls_server_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&host)
        .to_owned();
    Ok(ParsedEndpoint {
        host,
        port,
        path,
        sni,
    })
}

fn default_port(protocol: DnsProtocol) -> u16 {
    match protocol {
        DnsProtocol::Udp | DnsProtocol::Tcp => 53,
        DnsProtocol::Tls | DnsProtocol::Quic => 853,
        DnsProtocol::Https | DnsProtocol::H3 => 443,
    }
}

fn normalize_path(raw: &str) -> String {
    let raw = raw.trim();
    if raw.is_empty() {
        return DEFAULT_DOH_PATH.to_string();
    }
    if raw.starts_with('/') {
        raw.to_string()
    } else {
        format!("/{raw}")
    }
}

fn split_hostport_path(address: &str) -> (&str, &str) {
    // Prefer splitting on the first `/` that is not inside an IPv6 bracket.
    if let Some(bracket_end) = address.find(']') {
        let after_bracket = &address[bracket_end + 1..];
        if let Some(pos) = after_bracket.find('/') {
            return (&address[..bracket_end + 1 + pos], &after_bracket[pos..]);
        }
        return (address, "");
    }
    if let Some(pos) = address.find('/') {
        (&address[..pos], &address[pos..])
    } else {
        (address, "")
    }
}

fn split_host_port(hostport: &str) -> anyhow::Result<(String, Option<u16>)> {
    let hostport = hostport.trim();
    if let Some(rest) = hostport.strip_prefix('[') {
        // [ipv6] or [ipv6]:port
        let (inside, after) = rest
            .split_once(']')
            .ok_or_else(|| anyhow::anyhow!("unclosed IPv6 bracket in '{hostport}'"))?;
        let port = if let Some(p) = after.strip_prefix(':') {
            Some(
                p.parse::<u16>()
                    .map_err(|e| anyhow::anyhow!("invalid port in '{hostport}': {e}"))?,
            )
        } else if after.is_empty() {
            None
        } else {
            anyhow::bail!("junk after IPv6 address in '{hostport}'");
        };
        return Ok((inside.to_string(), port));
    }

    if hostport.parse::<IpAddr>().is_ok() {
        return Ok((hostport.to_string(), None));
    }

    // host:port — only split when suffix is numeric (so "dns.google" stays intact).
    if let Some((host, port_s)) = hostport.rsplit_once(':')
        && !host.is_empty()
        && port_s.chars().all(|c| c.is_ascii_digit())
        && !port_s.is_empty()
    {
        let port: u16 = port_s
            .parse()
            .map_err(|e| anyhow::anyhow!("invalid port in '{hostport}': {e}"))?;
        return Ok((host.to_string(), Some(port)));
    }
    Ok((hostport.to_string(), None))
}
