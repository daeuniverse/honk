//! DNS presentation over the response validator's record boundaries.

#[cfg(any(test, feature = "dns-syslog", feature = "native-api"))]
pub(crate) mod answers;

use std::fmt::{self, Write};
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::Serialize;
use thiserror::Error;

use super::{RecordBoundary, ResponseError, Section, read_u16, visit_layout};
#[cfg(any(test, feature = "native-api", feature = "dns-syslog"))]
use crate::dns::query::IngressProfile;
use crate::dns::query::{QueryContext, parse_name_into};

#[derive(Debug, Error)]
pub(crate) enum ProjectionError {
    #[error("invalid DNS wire message")]
    Invalid,
    #[error("DNS projection exceeds its byte budget")]
    Budget,
}

impl From<ResponseError> for ProjectionError {
    fn from(_: ResponseError) -> Self {
        Self::Invalid
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct DnsQuestion {
    pub name: String,
    #[serde(rename = "type")]
    pub rtype: String,
    pub class: String,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct DnsAnswer {
    pub name: String,
    #[serde(rename = "type")]
    pub rtype: String,
    pub class: String,
    pub ttl: u32,
    pub data: String,
}

#[cfg(any(test, feature = "native-api", feature = "dns-syslog"))]
pub(crate) fn context(
    query: &[u8],
    ingress: IngressProfile,
) -> Result<QueryContext, ProjectionError> {
    if query.len() > usize::from(u16::MAX) || query.get(4..6) != Some(&[0, 1]) {
        return Err(ProjectionError::Invalid);
    }
    QueryContext::parse_with_profile(query, ingress).map_err(|_| ProjectionError::Invalid)
}

#[cfg(any(test, feature = "native-api", feature = "dns-syslog"))]
pub(crate) fn question(
    query: &[u8],
    ingress: IngressProfile,
) -> Result<DnsQuestion, ProjectionError> {
    parsed_question(&context(query, ingress)?)
}

pub(crate) fn parsed_question(query: &QueryContext) -> Result<DnsQuestion, ProjectionError> {
    let mut name = String::new();
    write_name(
        &mut name,
        query.qname().ok_or(ProjectionError::Invalid)?.as_wire(),
    )
    .map_err(|_| ProjectionError::Invalid)?;
    Ok(DnsQuestion {
        name,
        rtype: record_type(query.qtype().ok_or(ProjectionError::Invalid)?.get()),
        class: record_class(query.qclass().ok_or(ProjectionError::Invalid)?.get()),
    })
}

pub(crate) fn measure(
    query: &QueryContext,
    response: &[u8],
    budget: usize,
) -> Result<usize, ProjectionError> {
    if response.len() > usize::from(u16::MAX) {
        return Err(ProjectionError::Invalid);
    }
    let mut charged = 2usize;
    let mut result = Ok(());
    visit_response(query, response, |record| {
        if result.is_err() {
            return;
        }
        result = (|| {
            let mut name = [0; 255];
            let (length, end) = parse_name_into(response, record.wire.start, &mut name)
                .map_err(|_| ProjectionError::Invalid)?;
            let rtype = read_u16(response, end)?;
            let mut size = JsonTextSize(0);
            write_name(&mut size, &name[..length]).map_err(|_| ProjectionError::Invalid)?;
            write_data(&mut size, response, rtype, end + 10, record.wire.end)?;
            if record.section == Section::Answer {
                // Object punctuation, type/class, TTL and the vector slot are bounded here.
                charged = charged.saturating_add(size.0 + 128 + size_of::<DnsAnswer>());
                if charged > budget {
                    return Err(ProjectionError::Budget);
                }
            }
            Ok(())
        })();
    })?;
    result?;
    if charged > budget {
        return Err(ProjectionError::Budget);
    }
    Ok(charged)
}

fn visit_response(
    query: &QueryContext,
    response: &[u8],
    visit: impl FnMut(RecordBoundary),
) -> Result<usize, ProjectionError> {
    // The bound listener intentionally returns header-only errors; do not invent an echo.
    if response.len() == 12 && response[3] & 15 != 0 && response[4..12] == [0; 8] {
        let mut header = [0; 12];
        header[2..4].copy_from_slice(&query.flags().to_be_bytes());
        let empty = QueryContext::parse_with_profile(&header, query.ingress())
            .map_err(|_| ProjectionError::Invalid)?;
        return visit_layout(&empty, response, visit).map_err(Into::into);
    }
    visit_layout(query, response, visit).map_err(Into::into)
}

struct JsonTextSize(usize);

impl Write for JsonTextSize {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        self.0 += value
            .bytes()
            .map(|byte| match byte {
                b'"' | b'\\' => 2,
                0..=31 => 6,
                _ => 1,
            })
            .sum::<usize>();
        Ok(())
    }
}

fn write_name(output: &mut impl Write, wire: &[u8]) -> fmt::Result {
    if wire == [0] {
        return output.write_char('.');
    }
    let mut cursor = 0;
    while wire[cursor] != 0 {
        let length = usize::from(wire[cursor]);
        cursor += 1;
        for &byte in &wire[cursor..cursor + length] {
            match byte {
                b'.' | b'\\' => write!(output, "\\{}", char::from(byte))?,
                33..=126 => output.write_char(char::from(byte))?,
                _ => write!(output, "\\{byte:03}")?,
            }
        }
        output.write_char('.')?;
        cursor += length;
    }
    Ok(())
}

fn data_name(
    output: &mut impl Write,
    response: &[u8],
    cursor: &mut usize,
    end: usize,
) -> Result<(), ProjectionError> {
    let mut wire = [0; 255];
    let (length, next) =
        parse_name_into(response, *cursor, &mut wire).map_err(|_| ProjectionError::Invalid)?;
    if next > end {
        return Err(ProjectionError::Invalid);
    }
    *cursor = next;
    write_name(output, &wire[..length]).map_err(|_| ProjectionError::Invalid)
}

fn read_u32(response: &[u8], offset: usize) -> Result<u32, ProjectionError> {
    let bytes = response
        .get(offset..offset + 4)
        .ok_or(ProjectionError::Invalid)?;
    Ok(u32::from_be_bytes(
        bytes.try_into().map_err(|_| ProjectionError::Invalid)?,
    ))
}

fn write_data(
    output: &mut impl Write,
    response: &[u8],
    rtype: u16,
    mut cursor: usize,
    end: usize,
) -> Result<(), ProjectionError> {
    let data = response.get(cursor..end).ok_or(ProjectionError::Invalid)?;
    fn invalid<T>(_: T) -> ProjectionError {
        ProjectionError::Invalid
    }
    match rtype {
        1 => {
            let bytes: [u8; 4] = data.try_into().map_err(invalid)?;
            write!(output, "{}", Ipv4Addr::from(bytes)).map_err(invalid)?;
        }
        28 => {
            let bytes: [u8; 16] = data.try_into().map_err(invalid)?;
            write!(output, "{}", Ipv6Addr::from(bytes)).map_err(invalid)?;
        }
        2 | 5 | 12 | 39 => {
            data_name(output, response, &mut cursor, end)?;
            if cursor != end {
                return Err(ProjectionError::Invalid);
            }
        }
        15 | 33 => {
            let fields = if rtype == 15 { 1 } else { 3 };
            if data.len() < fields * 2 + 1 {
                return Err(ProjectionError::Invalid);
            }
            for _ in 0..fields {
                write!(output, "{} ", read_u16(response, cursor)?).map_err(invalid)?;
                cursor += 2;
            }
            data_name(output, response, &mut cursor, end)?;
            if cursor != end {
                return Err(ProjectionError::Invalid);
            }
        }
        6 => {
            data_name(output, response, &mut cursor, end)?;
            output.write_char(' ').map_err(invalid)?;
            data_name(output, response, &mut cursor, end)?;
            if end - cursor != 20 {
                return Err(ProjectionError::Invalid);
            }
            for _ in 0..5 {
                write!(output, " {}", read_u32(response, cursor)?).map_err(invalid)?;
                cursor += 4;
            }
        }
        16 => {
            let mut first = true;
            while cursor < end {
                let length = usize::from(response[cursor]);
                cursor += 1;
                let text_end = cursor + length;
                if text_end > end {
                    return Err(ProjectionError::Invalid);
                }
                if !first {
                    output.write_char(' ').map_err(invalid)?;
                }
                first = false;
                output.write_char('"').map_err(invalid)?;
                for &byte in &response[cursor..text_end] {
                    match byte {
                        b'"' | b'\\' => write!(output, "\\{}", char::from(byte)),
                        32..=126 => output.write_char(char::from(byte)),
                        _ => write!(output, "\\{byte:03}"),
                    }
                    .map_err(invalid)?;
                }
                output.write_char('"').map_err(invalid)?;
                cursor = text_end;
            }
        }
        _ => {
            // RFC 3597 preserves unknown RDATA instead of inventing or omitting it.
            write!(output, "\\# {} ", data.len()).map_err(invalid)?;
            for byte in data {
                write!(output, "{byte:02X}").map_err(invalid)?;
            }
        }
    }
    Ok(())
}

pub(crate) const RECORD_TYPES: &[(u16, &str)] = &[
    (1, "A"),
    (2, "NS"),
    (5, "CNAME"),
    (6, "SOA"),
    (12, "PTR"),
    (15, "MX"),
    (16, "TXT"),
    (28, "AAAA"),
    (33, "SRV"),
    (35, "NAPTR"),
    (39, "DNAME"),
    (41, "OPT"),
    (43, "DS"),
    (44, "SSHFP"),
    (46, "RRSIG"),
    (47, "NSEC"),
    (48, "DNSKEY"),
    (50, "NSEC3"),
    (51, "NSEC3PARAM"),
    (52, "TLSA"),
    (64, "SVCB"),
    (65, "HTTPS"),
    (99, "SPF"),
    (255, "ANY"),
    (257, "CAA"),
];

pub(crate) fn record_type(value: u16) -> String {
    RECORD_TYPES
        .iter()
        .find(|(code, _)| *code == value)
        .map_or_else(|| format!("TYPE{value}"), |(_, name)| (*name).into())
}

fn record_class(value: u16) -> String {
    match value {
        1 => "IN",
        3 => "CH",
        4 => "HS",
        254 => "NONE",
        255 => "ANY",
        _ => return format!("CLASS{value}"),
    }
    .into()
}
