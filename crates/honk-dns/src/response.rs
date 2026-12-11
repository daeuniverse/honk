use std::net::IpAddr;
use std::ops::Range;
use std::sync::Arc;

use bytes::Bytes;
use thiserror::Error;

use super::query::{IngressProfile, QueryContext, TxId, parse_name_into};

pub mod presentation;

const HEADER_LEN: usize = 12;
const QR: u16 = 0x8000;
const TC: u16 = 0x0200;
const OPCODE_MASK: u16 = 0x7800;
const RA: u16 = 0x0080;
const QUERY_ECHO_MASK: u16 = OPCODE_MASK | 0x0110;
pub fn is_truncated(response: &[u8]) -> bool {
    let Some(flags) = response.get(2..4) else {
        return false;
    };
    u16::from_be_bytes([flags[0], flags[1]]) & TC != 0
}

/// Read the full twelve-bit RCODE without allocating a query or record list.
pub fn response_rcode(wire: &[u8]) -> Result<u16, ResponseError> {
    checked_response_rcode(None, wire)
}

pub(super) fn checked_response_rcode(
    request: Option<&QueryContext>,
    wire: &[u8],
) -> Result<u16, ResponseError> {
    let mut code = read_u16(wire, 2)? & 0x000f;
    let mut seen_opt = false;
    let mut invalid = false;
    visit_message(request, wire, |record| {
        let fields = record.fields;
        if read_u16(wire, fields) != Ok(41) {
            return;
        }
        if !record.is_opt || seen_opt {
            invalid = true;
            return;
        }
        seen_opt = true;
        code |= u16::from(wire[fields + 4]) << 4;
        let mut option = fields + 10;
        while option < record.wire.end {
            if option + 4 > record.wire.end {
                invalid = true;
                break;
            }
            option += 4 + usize::from(u16::from_be_bytes([wire[option + 2], wire[option + 3]]));
            if option > record.wire.end {
                invalid = true;
            }
        }
    })?;
    if invalid {
        return Err(ResponseError::MalformedRecord);
    }
    Ok(code)
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ResponseError {
    #[error("DNS response is shorter than its header")]
    HeaderTruncated,
    #[error("DNS response has QR clear")]
    QueryMessage,
    #[error("DNS response opcode does not match the request")]
    OpcodeMismatch,
    #[error("DNS response question does not match the request")]
    QuestionMismatch,
    #[error("DNS response contains a malformed record")]
    MalformedRecord,
    #[error("DNS response has trailing bytes")]
    TrailingBytes,
    #[error("truncated response is incompatible with the request ingress profile")]
    IncompatibleProfile,
    #[error("response template used with a different exact request")]
    RequestIdentityMismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    Answer,
    Authority,
    Additional,
}

#[derive(Debug, Clone)]
struct RecordBoundary {
    section: Section,
    wire: Range<usize>,
    fields: usize,
    is_opt: bool,
}

#[derive(Debug, Clone)]
pub struct ResponseTemplate {
    request_identity: Arc<[u8]>,
    wire: Bytes,
    question_end: usize,
    records: Vec<RecordBoundary>,
}

impl ResponseTemplate {
    pub fn check(request: &QueryContext, response: &[u8]) -> Result<(), ResponseError> {
        visit_layout(request, response, |_| {}).map(|_| ())
    }

    pub fn validate(request: &QueryContext, response: &[u8]) -> Result<Self, ResponseError> {
        let (question_end, records) = validate_layout(request, response)?;
        Ok(Self {
            request_identity: request.canonical_wire_arc(),
            wire: Bytes::copy_from_slice(response),
            question_end,
            records,
        })
    }

    pub fn validate_owned(request: &QueryContext, response: Bytes) -> Result<Self, ResponseError> {
        let (question_end, records) = validate_layout(request, &response)?;
        Ok(Self {
            request_identity: request.canonical_wire_arc(),
            wire: response,
            question_end,
            records,
        })
    }

    pub(crate) fn identity(&self) -> &[u8] {
        &self.request_identity
    }

    pub fn bytes(&self) -> &[u8] {
        &self.wire
    }

    pub fn wire(&self) -> Bytes {
        self.wire.clone()
    }

    pub fn render(&self, caller: &QueryContext) -> Result<Vec<u8>, ResponseError> {
        if caller.canonical_wire() != self.request_identity.as_ref() {
            return Err(ResponseError::RequestIdentityMismatch);
        }
        match caller.ingress() {
            IngressProfile::Udp { advertised_size } => {
                self.render_udp(caller.txid(), usize::from(advertised_size))
            }
            IngressProfile::Tcp | IngressProfile::Api | IngressProfile::Internal => {
                let mut response = self.wire.to_vec();
                set_txid(&mut response, caller.txid())?;
                Ok(response)
            }
        }
    }

    fn render_udp(&self, txid: TxId, limit: usize) -> Result<Vec<u8>, ResponseError> {
        if self.wire.len() <= limit {
            let mut response = self.wire.to_vec();
            set_txid(&mut response, txid)?;
            return Ok(response);
        }
        let prefix = self
            .wire
            .get(..self.question_end)
            .ok_or(ResponseError::MalformedRecord)?;
        if prefix.len() > limit {
            return Err(ResponseError::IncompatibleProfile);
        }
        let opt = self.records.iter().find(|r| r.is_opt);
        let opt_len = opt.map_or(0, |r| 1 + (r.wire.end - r.fields));
        let mut reserved = opt.filter(|_| prefix.len().saturating_add(opt_len) <= limit);
        let mut response = Vec::with_capacity(limit);
        response.extend_from_slice(prefix);
        let mut counts = [0u16; 3];
        for record in &self.records {
            let record_wire = self
                .wire
                .get(record.wire.clone())
                .ok_or(ResponseError::MalformedRecord)?;
            let available = if reserved.is_some() && !record.is_opt {
                limit - opt_len
            } else {
                limit
            };
            if response.len().saturating_add(record_wire.len()) > available {
                break;
            }
            response.extend_from_slice(record_wire);
            if record.is_opt {
                reserved = None;
            }
            let index = match record.section {
                Section::Answer => 0,
                Section::Authority => 1,
                Section::Additional => 2,
            };
            counts[index] = counts[index].saturating_add(1);
        }
        if let Some(opt) = reserved {
            // A compressed root may point into the omitted suffix. Emit its literal root at the tail.
            response.push(0);
            response.extend_from_slice(&self.wire[opt.fields..opt.wire.end]);
            counts[2] = counts[2].saturating_add(1);
        }
        set_txid(&mut response, txid)?;
        let flags = read_u16(&response, 2)? | TC;
        write_u16(&mut response, 2, flags)?;
        write_u16(&mut response, 6, counts[0])?;
        write_u16(&mut response, 8, counts[1])?;
        write_u16(&mut response, 10, counts[2])?;
        Ok(response)
    }
}

fn validate_layout(
    request: &QueryContext,
    response: &[u8],
) -> Result<(usize, Vec<RecordBoundary>), ResponseError> {
    let mut records = Vec::new();
    let question_end = visit_layout(request, response, |record| records.push(record))?;
    Ok((question_end, records))
}

fn visit_layout(
    request: &QueryContext,
    response: &[u8],
    visit: impl FnMut(RecordBoundary),
) -> Result<usize, ResponseError> {
    visit_message(Some(request), response, visit)
}

fn visit_message(
    request: Option<&QueryContext>,
    response: &[u8],
    mut visit: impl FnMut(RecordBoundary),
) -> Result<usize, ResponseError> {
    if response.len() < HEADER_LEN {
        return Err(ResponseError::HeaderTruncated);
    }
    let flags = read_u16(response, 2)?;
    if flags & QR == 0 {
        return Err(ResponseError::QueryMessage);
    }
    if request.is_some_and(|request| flags & OPCODE_MASK != request.flags() & OPCODE_MASK) {
        return Err(ResponseError::OpcodeMismatch);
    }
    if flags & TC != 0
        && request.is_some_and(|request| !matches!(request.ingress(), IngressProfile::Udp { .. }))
    {
        return Err(ResponseError::IncompatibleProfile);
    }
    let qdcount = read_u16(response, 4)?;
    if request.is_some_and(|request| usize::from(qdcount) != request.questions().len()) {
        return Err(ResponseError::QuestionMismatch);
    }
    let mut cursor = HEADER_LEN;
    let mut expected = request.map(QueryContext::questions);
    for _ in 0..qdcount {
        let mut name = [0; 255];
        let (length, name_end) = parse_name_into(response, cursor, &mut name)
            .map_err(|_| ResponseError::QuestionMismatch)?;
        let qtype = read_u16(response, name_end)?;
        let qclass = read_u16(response, name_end + 2)?;
        if let Some((expected_name, expected_type, expected_class)) =
            expected.as_mut().and_then(Iterator::next)
            && (&name[..length] != expected_name.as_wire()
                || qtype != expected_type.get()
                || qclass != expected_class.get())
        {
            return Err(ResponseError::QuestionMismatch);
        }
        cursor = name_end + 4;
    }
    let question_end = cursor;
    let sections = [
        (Section::Answer, read_u16(response, 6)?),
        (Section::Authority, read_u16(response, 8)?),
        (Section::Additional, read_u16(response, 10)?),
    ];
    for (section, count) in sections {
        for _ in 0..count {
            let start = cursor;
            let (end, fields, root_owner) = record_layout(response, cursor)?;
            cursor = end;
            visit(RecordBoundary {
                section,
                wire: start..cursor,
                fields,
                is_opt: section == Section::Additional
                    && root_owner
                    && read_u16(response, fields)? == 41,
            });
        }
    }
    if cursor != response.len() {
        return Err(ResponseError::TrailingBytes);
    }
    Ok(question_end)
}

fn record_layout(response: &[u8], start: usize) -> Result<(usize, usize, bool), ResponseError> {
    let mut name = [0; 255];
    let (length, name_end) =
        parse_name_into(response, start, &mut name).map_err(|_| ResponseError::MalformedRecord)?;
    let rdlength = usize::from(read_u16(response, name_end + 8)?);
    let end = (name_end + 10)
        .checked_add(rdlength)
        .filter(|end| *end <= response.len())
        .ok_or(ResponseError::MalformedRecord)?;
    Ok((end, name_end, name[..length] == [0]))
}

fn set_txid(response: &mut [u8], txid: TxId) -> Result<(), ResponseError> {
    write_u16(response, 0, txid.get())
}

fn read_u16(response: &[u8], offset: usize) -> Result<u16, ResponseError> {
    let bytes = response
        .get(offset..offset + 2)
        .ok_or(ResponseError::MalformedRecord)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn write_u16(response: &mut [u8], offset: usize, value: u16) -> Result<(), ResponseError> {
    response
        .get_mut(offset..offset + 2)
        .ok_or(ResponseError::MalformedRecord)?
        .copy_from_slice(&value.to_be_bytes());
    Ok(())
}

pub fn dns_error_flags(query: &[u8], rcode: u8) -> u16 {
    let request_flags = query
        .get(2..4)
        .map(|flags| u16::from_be_bytes([flags[0], flags[1]]))
        .unwrap_or(0x0100);
    QR | RA | (request_flags & QUERY_ECHO_MASK) | u16::from(rcode & 0x0f)
}

/// Build a minimal DNS error response while preserving the request payload.
pub fn build_dns_error_response(query: &[u8], rcode: u8) -> Vec<u8> {
    if query.len() < HEADER_LEN {
        return vec![0u8; HEADER_LEN];
    }
    let mut response = query.to_vec();
    response[2..4].copy_from_slice(&dns_error_flags(query, rcode).to_be_bytes());
    response
}

pub fn build_dns_servfail(query: &[u8]) -> Vec<u8> {
    build_dns_error_response(query, 2)
}

pub fn build_dns_refused(query: &[u8]) -> Vec<u8> {
    build_dns_error_response(query, 5)
}

/// Build a NODATA response while preserving the exact question bytes.
pub fn make_empty_response(raw_query: &[u8], query: &QueryContext) -> Vec<u8> {
    make_address_response(raw_query, query, &[], 0)
}

pub fn make_address_response(
    raw_query: &[u8],
    query: &QueryContext,
    addresses: &[IpAddr],
    ttl: u32,
) -> Vec<u8> {
    let (mut response, name_pointer) =
        response_prefix(raw_query, query, 0, addresses.len().saturating_mul(28));
    let qtype = query.qtype().map(|value| value.get()).unwrap_or_default();
    let mut answer_count = 0u16;
    for address in addresses {
        if answer_count == u16::MAX {
            break;
        }
        match (qtype, address) {
            (1, IpAddr::V4(address)) => {
                append_address_record(&mut response, name_pointer, 1, ttl, &address.octets());
            }
            (28, IpAddr::V6(address)) => {
                append_address_record(&mut response, name_pointer, 28, ttl, &address.octets());
            }
            _ => continue,
        }
        answer_count += 1;
    }
    response[6..8].copy_from_slice(&answer_count.to_be_bytes());
    append_edns(&mut response, query, 0);
    response
}

/// The header and question of a local answer with `rcode` and empty
/// sections, plus a compression pointer to the question name.
pub(crate) fn response_prefix(
    raw_query: &[u8],
    query: &QueryContext,
    rcode: u8,
    answer_capacity: usize,
) -> (Vec<u8>, [u8; 2]) {
    let question_end = query
        .question_offsets()
        .map(|offsets| offsets.end())
        .unwrap_or(12)
        .min(raw_query.len());
    let mut response = Vec::with_capacity(
        question_end
            .saturating_add(answer_capacity)
            .saturating_add(11),
    );
    response.extend_from_slice(&raw_query[..question_end]);
    response.resize(response.len().max(12), 0);
    response[2..4].copy_from_slice(&dns_error_flags(raw_query, rcode).to_be_bytes());
    response[4..6].copy_from_slice(&1u16.to_be_bytes());
    response[6..12].fill(0);

    let question_offset = query
        .question_offsets()
        .and_then(|offsets| u16::try_from(offsets.start()).ok())
        .filter(|offset| *offset <= 0x3fff)
        .unwrap_or(12);
    (response, (0xc000 | question_offset).to_be_bytes())
}

pub(crate) fn append_edns(response: &mut Vec<u8>, query: &QueryContext, rcode: u16) {
    if let Some(edns) = query
        .edns()
        .filter(|edns| edns.version() == 0 || rcode > 15)
    {
        response[10..12].copy_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&[0, 0, 41]);
        response.extend_from_slice(&edns.advertised_size().to_be_bytes());
        let flags = if edns.dnssec_ok() { 0x8000u32 } else { 0 };
        response.extend_from_slice(&((u32::from(rcode >> 4) << 24) | flags).to_be_bytes());
        response.extend_from_slice(&0u16.to_be_bytes());
    }
}

fn append_address_record(
    response: &mut Vec<u8>,
    name_pointer: [u8; 2],
    record_type: u16,
    ttl: u32,
    address: &[u8],
) {
    response.extend_from_slice(&name_pointer);
    response.extend_from_slice(&record_type.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&ttl.to_be_bytes());
    let rdlength = if record_type == 1 { 4u16 } else { 16u16 };
    response.extend_from_slice(&rdlength.to_be_bytes());
    response.extend_from_slice(address);
}

pub fn make_error_response(query: &QueryContext, rcode: u8) -> Vec<u8> {
    let (mut response, _) = response_prefix(query.canonical_wire(), query, rcode, 0);
    response[..2].copy_from_slice(&query.txid().get().to_be_bytes());
    append_edns(&mut response, query, u16::from(rcode));
    response
}

#[cfg(test)]
mod tests;
