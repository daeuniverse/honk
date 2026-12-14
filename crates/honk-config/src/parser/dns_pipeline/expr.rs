use super::*;
use crate::dns::{DnsClientSubnet, decode_ip_or_cidr, parse_qtype_token};
use crate::types::parse_duration_ms;
use std::num::NonZeroU32;

/// The lexer owns quoting. Only punctuation outside parentheses separates stages and arguments.
pub(super) fn parts<'d, 'a>(
    t: Text<'d, 'a>,
    sep: &str,
) -> Result<Vec<Text<'d, 'a>>, DetailedConfigError> {
    let mut result = Vec::new();
    let mut brackets = t.parentheses().peekable();
    let mut depth = 0usize;
    let mut start = 0;
    let mut advance = |end: usize| {
        while let Some(&(_, c)) = brackets.peek().filter(|(at, _)| *at < end) {
            brackets.next();
            if c == b'(' {
                depth += 1;
            } else {
                depth = depth
                    .checked_sub(1)
                    .ok_or_else(|| bad(t, "unbalanced DNS expression"))?;
            }
            if depth > 32 {
                return Err(bad(t, "DNS expression nesting is too deep"));
            }
        }
        Ok(depth)
    };
    for position in t.delimiter_positions(sep) {
        if advance(position)? != 0 {
            continue;
        }
        let mut offset = position - t.span.start;
        let end = offset + sep.len();
        if sep == ">" {
            if offset == 0 || !matches!(t.raw().as_bytes()[offset - 1], b'-' | b'|') {
                continue;
            }
            offset -= 1;
            if end == t.raw().len() {
                return Err(bad(t, "place the connector at the start of the next line"));
            }
            if offset == 0
                || !t.raw().as_bytes()[offset - 1].is_ascii_whitespace()
                || !t.raw().as_bytes()[end].is_ascii_whitespace()
            {
                return Err(bad(t, "separate DNS stage connectors with whitespace"));
            }
        }
        result.push(t.sub(start, offset));
        start = end;
    }
    if advance(t.span.end)? != 0 {
        return Err(bad(t, "unbalanced DNS expression"));
    }
    result.push(t.sub(start, t.raw().len()));
    Ok(result)
}

fn call<'d, 'a>(t: Text<'d, 'a>) -> Result<(&'d str, Option<Text<'d, 'a>>), DetailedConfigError> {
    let t = t.trim();
    let Some(open) = t.find("(") else {
        return Ok((t.unquote().raw(), None));
    };
    let (args, tail) = t
        .sub(open, t.raw().len())
        .parenthesized()
        .ok_or_else(|| bad(t, "unbalanced DNS expression"))?;
    if !tail.trim().raw().is_empty() {
        return Err(bad(tail, "unexpected text after DNS expression"));
    }
    Ok((t.sub(0, open).trim().raw(), Some(args.trim())))
}

fn args<'d, 'a>(t: Text<'d, 'a>) -> Result<Vec<Text<'d, 'a>>, DetailedConfigError> {
    let mut values = parts(t, ",")?;
    for v in &mut values {
        *v = v.trim();
        if v.unquote().raw().is_empty() {
            return Err(bad(*v, "expected a DNS argument"));
        }
    }
    Ok(values)
}

fn number(t: Text<'_, '_>) -> Result<NonZeroU32, DetailedConfigError> {
    t.unquote()
        .raw()
        .parse()
        .map_err(|_| bad(t, "DNS TTL must be a positive integer"))
}

fn time(t: Text<'_, '_>) -> Result<u64, DetailedConfigError> {
    parse_duration_ms(t.unquote().raw())
        .filter(|ms| *ms > 0)
        .ok_or_else(|| bad(t, "expected a positive DNS duration"))
}

fn ttl(t: Text<'_, '_>) -> Result<Ttl, DetailedConfigError> {
    let mut ttl = Ttl {
        min: None,
        max: None,
    };
    if let Some(pos) = t.find("..") {
        let (a, b) = (t.sub(0, pos).trim(), t.sub(pos + 2, t.raw().len()).trim());
        if !a.raw().is_empty() {
            ttl.min = Some(number(a)?);
        }
        if !b.raw().is_empty() {
            ttl.max = Some(number(b)?);
        }
    } else if t.find(":").is_some() {
        for arg in args(t)? {
            match arg.kv() {
                Some((k, v)) if k.raw() == "min" && ttl.min.is_none() => ttl.min = Some(number(v)?),
                Some((k, v)) if k.raw() == "max" && ttl.max.is_none() => ttl.max = Some(number(v)?),
                _ => return Err(bad(arg, "expected unique min or max TTL bounds")),
            }
        }
    } else {
        ttl.min = Some(number(t)?);
        ttl.max = ttl.min;
    }
    if !ttl.valid() {
        return Err(bad(t, "DNS TTL bounds must be positive and ordered"));
    }
    Ok(ttl)
}

pub(super) fn conditions(t: Text<'_, '_>) -> Result<Vec<Condition>, DetailedConfigError> {
    parts(t, "&&")?
        .into_iter()
        .map(|t| {
            let t = t.trim();
            let not = t.raw().starts_with('!');
            let (name, body) = call(t.sub(usize::from(not), t.raw().len()))?;
            let pred = match (name, body) {
                ("has_resp", None) => Predicate::HasResp,
                ("has_wanted_ans", None) => Predicate::HasWantedAns,
                (name, Some(body)) => {
                    let mut a = args(body)?;
                    for v in &mut a {
                        *v = v.unquote();
                    }
                    match name {
                        "qname" => Predicate::Qname(dns::parse_dns_qname_args(&a)),
                        "cname" => Predicate::Cname(dns::parse_dns_qname_args(&a)),
                        "qtype" => Predicate::Qtype(
                            a.iter()
                                .map(|v| {
                                    parse_qtype_token(v.raw())
                                        .ok_or_else(|| bad(*v, "unknown DNS query type"))
                                })
                                .collect::<Result<_, _>>()?,
                        ),
                        "subtag" => Predicate::Subtag(dns::parse_dns_subtag_args(body)),
                        "upstream" => Predicate::Upstream(
                            a.iter().map(|v| v.raw().to_ascii_lowercase()).collect(),
                        ),
                        "sip" => Predicate::Sip(
                            a.iter()
                                .map(|v| {
                                    decode_ip_or_cidr(v.raw())
                                        .map(|n| n.network)
                                        .ok_or_else(|| bad(*v, "invalid source IP network"))
                                })
                                .collect::<Result<_, _>>()?,
                        ),
                        "resp_ip" => {
                            let (cidrs, geoip) = dns::parse_dns_ip_args(&a);
                            Predicate::RespIp {
                                cidrs: cidrs
                                    .iter()
                                    .map(|s| {
                                        decode_ip_or_cidr(s)
                                            .map(|n| n.network)
                                            .ok_or_else(|| bad(body, "invalid answer IP network"))
                                    })
                                    .collect::<Result<_, _>>()?,
                                geoip,
                            }
                        }
                        "ingress" => Predicate::Ingress(
                            a.iter()
                                .map(|v| match v.raw() {
                                    "transparent" => Ok(Ingress::Transparent),
                                    "bind" => Ok(Ingress::Bind),
                                    "internal" => Ok(Ingress::Internal),
                                    "api" => Ok(Ingress::Api),
                                    _ => Err(bad(*v, "unknown DNS ingress")),
                                })
                                .collect::<Result<_, _>>()?,
                        ),
                        "qclass" | "rcode" => {
                            let values = a
                                .iter()
                                .map(|v| {
                                    let n = match (name, v.raw().to_ascii_lowercase().as_str()) {
                                        ("qclass", "in") => 1,
                                        ("qclass", "ch") => 3,
                                        ("qclass", "hs") => 4,
                                        ("qclass", "any") => 255,
                                        ("rcode", "noerror") => 0,
                                        ("rcode", "formerr") => 1,
                                        ("rcode", "servfail") => 2,
                                        ("rcode", "nxdomain") => 3,
                                        ("rcode", "notimp") => 4,
                                        ("rcode", "refused") => 5,
                                        _ => v.raw().parse().map_err(|_| {
                                            bad(*v, "unknown DNS class or response code")
                                        })?,
                                    };
                                    Ok(n)
                                })
                                .collect::<Result<_, DetailedConfigError>>()?;
                            if name == "rcode" {
                                Predicate::Rcode(values)
                            } else {
                                Predicate::Qclass(values)
                            }
                        }
                        _ => return Err(bad(t, "unknown DNS predicate")),
                    }
                }
                _ => return Err(bad(t, "expected a DNS predicate")),
            };
            Ok(Condition {
                not,
                predicate: pred,
            })
        })
        .collect()
}

pub(super) fn stage(t: Text<'_, '_>, out: &mut Vec<StageExpr>) -> Result<(), DetailedConfigError> {
    let (name, body) = call(t)?;
    if let Some(body) = body {
        return field(name, body, out);
    }
    out.push(match name {
        "asis" => StageExpr::Asis,
        "hosts" => StageExpr::Hosts,
        "accept" => StageExpr::Accept,
        "reject" => StageExpr::Reject(Reject::Nodata),
        _ if identifier(name) => StageExpr::Forward(name.to_ascii_lowercase()),
        _ => {
            return Err(bad(
                t,
                "invalid DNS target; use a resolver or upstream name",
            ));
        }
    });
    Ok(())
}

pub(super) fn field(
    name: &str,
    t: Text<'_, '_>,
    out: &mut Vec<StageExpr>,
) -> Result<(), DetailedConfigError> {
    let v = t.unquote().raw();
    let item = match name {
        "drop_qtype" => StageExpr::DropQtype(
            args(t)?
                .into_iter()
                .map(|a| {
                    parse_qtype_token(a.unquote().raw())
                        .ok_or_else(|| bad(a, "invalid DNS query type"))
                })
                .collect::<Result<_, _>>()?,
        ),
        "cache" if matches!(v, "off" | "false") => StageExpr::CacheOff,
        "project" => StageExpr::Project(match v {
            "on" | "true" => true,
            "off" | "false" => false,
            _ => return Err(bad(t, "expected on or off")),
        }),
        "prefer" => StageExpr::Prefer(match v {
            "ipv4" => Prefer::Ipv4,
            "ipv6" => Prefer::Ipv6,
            "off" | "none" => Prefer::Off,
            _ => return Err(bad(t, "expected ipv4, ipv6 or off")),
        }),
        "ttl" => StageExpr::Ttl(ttl(t)?),
        "timeout" => StageExpr::Timeout(time(t)?),
        "ecs" if v == "strip" => StageExpr::Ecs(Ecs::Strip),
        "ecs" => StageExpr::Ecs(match DnsConfig::parse_client_subnet(v).ok().flatten() {
            Some(DnsClientSubnet::Auto { target }) => Ecs::Auto(target),
            Some(DnsClientSubnet::Preset(n)) => Ecs::Preset(n),
            None => return Err(bad(t, "invalid ECS policy")),
        }),
        "reject" => StageExpr::Reject(match v {
            "nodata" => Reject::Nodata,
            "nxdomain" => Reject::Nxdomain,
            "refused" => Reject::Refused,
            _ => return Err(bad(t, "expected nodata, nxdomain or refused")),
        }),
        "reply" => {
            let mut addresses = Vec::new();
            let mut ttl = None;
            for a in args(t)? {
                if let Some((k, v)) = a.kv()
                    && k.raw() == "ttl"
                {
                    if ttl.replace(number(v)?).is_some() {
                        return Err(bad(k, "duplicate reply TTL"));
                    }
                } else {
                    addresses.push(
                        a.unquote()
                            .raw()
                            .parse()
                            .map_err(|_| bad(a, "reply requires literal IP addresses"))?,
                    );
                }
            }
            StageExpr::Reply { addresses, ttl }
        }
        "forward" => {
            let a = args(t)?;
            if a.len() > 2 || !identifier(a[0].unquote().raw()) {
                return Err(bad(t, "forward requires a name and optional timeout"));
            }
            if let Some(param) = a.get(1) {
                let (_, v) = param
                    .kv()
                    .filter(|(k, _)| k.raw() == "timeout")
                    .ok_or_else(|| bad(*param, "expected timeout after forward target"))?;
                out.push(StageExpr::Timeout(time(v)?));
            }
            StageExpr::Forward(a[0].unquote().raw().to_ascii_lowercase())
        }
        "fallback" | "parallel" => {
            let mut b = Branches {
                branches: Vec::new(),
                wait_ms: None,
                primary_timeout_ms: None,
                accept: Vec::new(),
            };
            for a in args(t)? {
                if let Some((k, v)) = a.kv() {
                    match k.raw() {
                        "wait" if b.wait_ms.is_none() => {
                            b.wait_ms = Some(time(v)?);
                            continue;
                        }
                        "primary_timeout" if b.primary_timeout_ms.is_none() => {
                            b.primary_timeout_ms = Some(time(v)?);
                            continue;
                        }
                        "accept" if b.accept.is_empty() => {
                            b.accept = conditions(v)?;
                            continue;
                        }
                        _ => {}
                    }
                }
                let mut branch = Vec::new();
                for s in parts(a, ">")? {
                    stage(s.trim(), &mut branch)?;
                }
                branch.sort_by_key(StageExpr::order);
                b.branches.push(branch);
            }
            if name == "fallback" {
                StageExpr::Fallback(b)
            } else {
                StageExpr::Parallel(b)
            }
        }
        _ => return Err(bad(t, "unknown DNS stage or unsupported stage value")),
    };
    out.push(item);
    Ok(())
}
