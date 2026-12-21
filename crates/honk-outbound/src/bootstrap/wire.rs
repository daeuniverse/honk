//! Wire names retain their length octets so embedded dots never alias a label boundary.
use super::*;

pub(super) const QTYPE_HTTPS: u16 = 65;
const SVCB_KEY_ECH: u16 = 5;

pub(super) fn build_query(host: &str, qtype: u16) -> io::Result<Vec<u8>> {
    let host = host.strip_suffix('.').unwrap_or(host);
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid DNS name");
    if host.len() > 253 {
        return Err(invalid());
    }
    let mut q = vec![0; 12];
    q[..2].copy_from_slice(&rand::random::<u16>().to_be_bytes());
    q[2] = 1;
    q[5] = 1;
    for label in host.split('.') {
        let len = u8::try_from(label.len()).map_err(|_| invalid())?;
        if !(1..=63).contains(&len) {
            return Err(invalid());
        }
        q.push(len);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    Ok(q)
}

pub(super) fn answers_query(query: &[u8], resp: &[u8]) -> bool {
    let end = query.len() - 4;
    resp.len() >= query.len()
        && resp[..2] == query[..2]
        && resp[2] & 0xf8 == 0x80
        && resp[4..6] == [0, 1]
        && resp[12..end].eq_ignore_ascii_case(&query[12..end])
        && resp[end..query.len()] == query[end..]
}

pub(super) fn bad() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid bootstrap DNS response")
}

fn name(msg: &[u8], cursor: &mut usize) -> io::Result<Vec<u8>> {
    let mut pos = *cursor;
    let mut limit = msg.len();
    let mut out = Vec::new();
    let mut jumps = 0;
    loop {
        let len = *msg[..limit].get(pos).ok_or_else(bad)?;
        if len >= 192 {
            let low = *msg[..limit].get(pos + 1).ok_or_else(bad)?;
            if jumps == 0 {
                *cursor = pos + 2;
            }
            jumps += 1;
            limit = pos;
            pos = u16::from_be_bytes([len & 63, low]) as usize;
            if jumps > 16 || pos < 12 {
                return Err(bad());
            }
            continue;
        }
        let end = pos + 1 + usize::from(len);
        if len > 63 || end > limit || out.len() + end - pos > 255 {
            return Err(bad());
        }
        out.extend_from_slice(&msg[pos..end]);
        pos = end;
        if len == 0 {
            if jumps == 0 {
                *cursor = pos;
            }
            out.make_ascii_lowercase();
            return Ok(out);
        }
    }
}

struct Record {
    owner: Vec<u8>,
    kind: u16,
    ttl: u32,
    data: std::ops::Range<usize>,
}

fn records(msg: &[u8]) -> io::Result<(Vec<u8>, Vec<Record>)> {
    if msg.len() < 12 || msg[4..6] != [0, 1] || msg[2] & 2 != 0 {
        return Err(bad());
    }
    let mut pos = 12;
    let question = name(msg, &mut pos)?;
    pos += 4;
    if pos > msg.len() {
        return Err(bad());
    }
    let mut answers = Vec::new();
    match msg[3] & 15 {
        0 => (),
        3 => return Ok((question, answers)),
        code => return Err(io::Error::other(format!("bootstrap DNS RCODE {code}"))),
    }
    for _ in 0..u16::from_be_bytes([msg[6], msg[7]]) {
        let owner = name(msg, &mut pos)?;
        let header = msg.get(pos..pos + 10).ok_or_else(bad)?;
        let kind = u16::from_be_bytes([header[0], header[1]]);
        let class = u16::from_be_bytes([header[2], header[3]]);
        let ttl = u32::from_be_bytes(header[4..8].try_into().map_err(|_| bad())?);
        let len = u16::from_be_bytes([header[8], header[9]]);
        pos += header.len();
        let data = pos..pos + usize::from(len);
        pos = data.end;
        if pos > msg.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated rdata",
            ));
        }
        if class == 1 {
            answers.push(Record {
                owner,
                kind,
                ttl,
                data,
            });
        }
    }
    Ok((question, answers))
}

pub(super) fn parse_answers(msg: &[u8], qtype: u16) -> io::Result<Records> {
    let (mut owner, answers) = records(msg)?;
    let mut ttl = u32::MAX;
    for hop in 0..=16 {
        let Some(alias) = answers.iter().find(|r| r.owner == owner && r.kind == 5) else {
            break;
        };
        let mut pos = alias.data.start;
        owner = name(msg, &mut pos)?;
        if hop == 16 || pos != alias.data.end {
            return Err(bad());
        }
        ttl = ttl.min(alias.ttl);
    }
    let mut ips = Vec::new();
    for r in answers
        .into_iter()
        .filter(|r| r.kind == qtype && r.owner == owner)
    {
        let bytes = &msg[r.data];
        let ip = match qtype {
            1 if let Ok(octets) = <[u8; 4]>::try_from(bytes) => IpAddr::from(octets),
            28 if let Ok(octets) = <[u8; 16]>::try_from(bytes) => IpAddr::from(octets),
            _ => continue,
        };
        ttl = ttl.min(r.ttl);
        if ips.len() < 32 && !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    Ok(Records {
        min_ttl: (!ips.is_empty()).then_some(ttl),
        ips,
        sort_by_strategy: false,
    })
}

pub(super) fn parse_https_rr_ech(msg: &[u8]) -> Option<(Vec<u8>, u32)> {
    records(msg).ok()?.1.into_iter().find_map(|r| {
        let data = &msg[r.data];
        if r.kind != QTYPE_HTTPS || data.len() < 3 || data[..2] == [0, 0] {
            return None;
        }
        let mut pos = 2;
        name(data, &mut pos).ok()?;
        while pos + 4 <= data.len() {
            let key = u16::from_be_bytes([data[pos], data[pos + 1]]);
            let len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
            pos += 4;
            if key == SVCB_KEY_ECH {
                return Some((data.get(pos..pos + len)?.to_vec(), r.ttl));
            }
            pos += len;
        }
        None
    })
}
