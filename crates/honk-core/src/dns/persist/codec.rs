use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::time::Duration;

use honk_dns::cache::{CacheKey, KeyIdentity};
use honk_dns::ir::CompiledPipeline;
use honk_dns::outcome::{
    FlightAnswer, FreshCacheEntry, OutcomeStatus, ProjectionPermission, WinningView,
};
use honk_dns::query::{IngressProfile, QueryContext};
use honk_dns::response::ResponseTemplate;
use tokio::time::Instant;

const MAGIC: &[u8; 4] = b"HDNS";
const VERSION: u8 = 3;

pub(super) struct EncodedEntry {
    pub suffix: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, thiserror::Error)]
pub(super) enum DecodeError {
    #[error("unsupported DNS persistence version {0}")]
    Version(u8),
    #[error("invalid DNS persistence row")]
    Corrupt,
    #[error("DNS persistence policy changed")]
    PolicyMismatch,
    #[error("expired DNS persistence row")]
    Stale,
}

fn key_bytes(key: &CacheKey) -> Vec<u8> {
    let wire = key.identity.canonical_wire();
    let mut bytes = Vec::with_capacity(4 + 1 + 32 + 2 + 27 + 4 + wire.len() + 3);
    bytes.extend_from_slice(MAGIC);
    bytes.push(VERSION);
    bytes.extend_from_slice(&key.identity.policy().0);
    bytes.extend_from_slice(&key.resolve_cache_id.to_be_bytes());
    match key.asis_dst {
        None => bytes.push(0),
        Some(SocketAddr::V4(addr)) => {
            bytes.push(4);
            bytes.extend_from_slice(&addr.ip().octets());
            bytes.extend_from_slice(&addr.port().to_be_bytes());
        }
        Some(SocketAddr::V6(addr)) => {
            bytes.push(6);
            bytes.extend_from_slice(&addr.ip().octets());
            bytes.extend_from_slice(&addr.port().to_be_bytes());
            bytes.extend_from_slice(&addr.flowinfo().to_be_bytes());
            bytes.extend_from_slice(&addr.scope_id().to_be_bytes());
        }
    }
    bytes.extend_from_slice(&(wire.len() as u32).to_be_bytes());
    bytes.extend_from_slice(wire);
    match key.identity.ingress() {
        IngressProfile::Udp { advertised_size } => {
            bytes.push(0);
            bytes.extend_from_slice(&advertised_size.to_be_bytes());
        }
        IngressProfile::Tcp => bytes.push(1),
        IngressProfile::Api => bytes.push(2),
        IngressProfile::Internal => bytes.push(3),
    }
    bytes
}

pub(super) fn key_suffix(key: &CacheKey) -> String {
    crate::configuration::digest(&key_bytes(key))
}

pub(super) fn encode(put: &super::Put) -> EncodedEntry {
    let mut bytes = key_bytes(&put.key);
    let suffix = crate::configuration::digest(&bytes);
    let leaf = put.leaf.as_bytes();
    bytes.reserve(8 + 2 + 1 + 4 + leaf.len() + put.response.len());
    bytes.extend_from_slice(&put.expire_at_unix.to_be_bytes());
    bytes.extend_from_slice(&put.view.encode());
    bytes.push(u8::from(put.status == OutcomeStatus::Rejected));
    bytes.extend_from_slice(&(leaf.len() as u32).to_be_bytes());
    bytes.extend_from_slice(leaf);
    bytes.extend_from_slice(&put.response);
    EncodedEntry { suffix, bytes }
}

fn take<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N], DecodeError> {
    bytes
        .split_off(..N)
        .and_then(|b| b.try_into().ok())
        .ok_or(DecodeError::Corrupt)
}

fn field<'a>(bytes: &mut &'a [u8]) -> Result<&'a [u8], DecodeError> {
    let n = u32::from_be_bytes(take(bytes)?) as usize;
    bytes.split_off(..n).ok_or(DecodeError::Corrupt)
}

struct StoredKey<'a> {
    digest: [u8; 32],
    id: u16,
    dst: Option<SocketAddr>,
    wire: &'a [u8],
    ingress: IngressProfile,
}

impl<'a> StoredKey<'a> {
    fn read(bytes: &mut &'a [u8]) -> Result<Self, DecodeError> {
        if &take::<4>(bytes)? != MAGIC {
            return Err(DecodeError::Corrupt);
        }
        let [v] = take(bytes)?;
        if v != VERSION {
            return Err(DecodeError::Version(v));
        }
        let digest = take(bytes)?;
        let id = u16::from_be_bytes(take(bytes)?);
        let dst = match take(bytes)? {
            [0] => None,
            [4] => Some(SocketAddr::new(
                Ipv4Addr::from(take::<4>(bytes)?).into(),
                u16::from_be_bytes(take(bytes)?),
            )),
            [6] => Some(
                SocketAddrV6::new(
                    Ipv6Addr::from(take::<16>(bytes)?),
                    u16::from_be_bytes(take(bytes)?),
                    u32::from_be_bytes(take(bytes)?),
                    u32::from_be_bytes(take(bytes)?),
                )
                .into(),
            ),
            _ => return Err(DecodeError::Corrupt),
        };
        let wire = field(bytes)?;
        let ingress = match take(bytes)? {
            [0] => IngressProfile::Udp {
                advertised_size: u16::from_be_bytes(take(bytes)?),
            },
            [1] => IngressProfile::Tcp,
            [2] => IngressProfile::Api,
            [3] => IngressProfile::Internal,
            _ => return Err(DecodeError::Corrupt),
        };
        Ok(Self {
            digest,
            id,
            dst,
            wire,
            ingress,
        })
    }
}

pub(super) fn question_matches(mut bytes: &[u8], name: &str, types: &[u16]) -> bool {
    StoredKey::read(&mut bytes).is_ok_and(|key| super::question_matches(key.wire, name, types))
}

pub(super) fn decode(
    suffix: &str,
    row: &[u8],
    pipeline: &CompiledPipeline,
    now: u64,
) -> Result<(CacheKey, FlightAnswer), DecodeError> {
    if row.len() > super::worker::MAX_ENTRY_BYTES {
        return Err(DecodeError::Corrupt);
    }
    let mut bytes = row;
    let stored = StoredKey::read(&mut bytes)?;
    if crate::configuration::digest(&row[..row.len() - bytes.len()]) != suffix {
        return Err(DecodeError::Corrupt);
    }
    if stored.digest != pipeline.policy.0 {
        return Err(DecodeError::PolicyMismatch);
    }
    let expires = u64::from_be_bytes(take(&mut bytes)?);
    let view = WinningView::decode(take(&mut bytes)?).ok_or(DecodeError::Corrupt)?;
    let status = match take(&mut bytes)? {
        [0] => OutcomeStatus::Accepted,
        [1] => OutcomeStatus::Rejected,
        _ => return Err(DecodeError::Corrupt),
    };
    let leaf = std::str::from_utf8(field(&mut bytes)?).map_err(|_| DecodeError::Corrupt)?;
    let label = pipeline
        .resolve_label(stored.id)
        .ok_or(DecodeError::Corrupt)?;
    if !pipeline.can_restore_leaf(stored.id, stored.dst.is_some(), leaf) {
        return Err(DecodeError::Corrupt);
    }
    let q = QueryContext::parse_with_profile(stored.wire, stored.ingress)
        .map_err(|_| DecodeError::Corrupt)?;
    if !q.is_cacheable()
        || q.canonical_wire() != stored.wire
        || honk_dns::response::is_truncated(bytes)
    {
        return Err(DecodeError::Corrupt);
    }
    let template = ResponseTemplate::validate(&q, bytes).map_err(|_| DecodeError::Corrupt)?;
    let rcode = honk_dns::response::response_rcode(bytes).map_err(|_| DecodeError::Corrupt)?;
    if matches!(rcode, 2 | 3)
        || (status == OutcomeStatus::Rejected && (rcode != 0 || bytes[6..8] != [0, 0]))
    {
        return Err(DecodeError::Corrupt);
    }
    let remaining = expires
        .checked_sub(now)
        .filter(|v| *v != 0)
        .ok_or(DecodeError::Stale)?;
    let ttl = u32::try_from(remaining).map_err(|_| DecodeError::Corrupt)?;
    let projection = ProjectionPermission::from_answer(&q, bytes, status, false);
    Ok((
        CacheKey {
            identity: KeyIdentity::new(&q, pipeline.policy),
            resolve_cache_id: stored.id,
            asis_dst: stored.dst,
        },
        FlightAnswer {
            template: Arc::new(template),
            winning_view: view,
            status,
            projection,
            fresh: FreshCacheEntry {
                revision: None,
                expires_at: Instant::now() + Duration::from_secs(u64::from(ttl)),
                shared_flight: false,
            },
            resolver: label.clone(),
            leaf: Some(Arc::from(leaf)),
        },
    ))
}
