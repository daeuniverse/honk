use std::io;
use std::net::SocketAddr;

use bytes::Bytes;
use rand::RngExt;

use crate::proxy::addr::SocksAddr;
use crate::quic::{DatagramFrames, recv_read_exact as read_exact};

/// Auth request target: `POST https://hysteria/auth` (`protocol/http.go:8-10`).
pub(super) const URL_HOST: &str = "hysteria";
pub(super) const URL_PATH: &str = "/auth";

pub(super) const HEADER_AUTH: &str = "hysteria-auth";
pub(super) const HEADER_UDP: &str = "hysteria-udp";
pub(super) const HEADER_CC_RX: &str = "hysteria-cc-rx";
pub(super) const HEADER_PADDING: &str = "hysteria-padding";

/// Authentication success status (`protocol/http.go:17`).
pub(super) const STATUS_AUTH_OK: u16 = 233;

/// TCP request frame type on a client bi stream (`protocol/proxy.go:16`).
pub(super) const FRAME_TYPE_TCP_REQUEST: u64 = 0x401;

/// DoS guards mirrored from `protocol/proxy.go:19-24`.
pub(super) const MAX_ADDRESS_LENGTH: u64 = 2048;
pub(super) const MAX_MESSAGE_LENGTH: u64 = 2048;
pub(super) const MAX_PADDING_LENGTH: u64 = 4096;
pub(super) const MAX_UDP_SIZE: usize = 4096;

/// Padding ranges (`protocol/padding.go:26-31`).
pub(super) const AUTH_PADDING_MIN: usize = 256;
pub(super) const AUTH_PADDING_MAX: usize = 2048;
pub(super) const TCP_PADDING_MIN: usize = 64;
pub(super) const TCP_PADDING_MAX: usize = 512;

/// Generous cap for one HEADERS frame payload (the auth response is ~3 KB).
pub(super) const MAX_FIELD_SECTION: u64 = 64 * 1024;

// QUIC varints (RFC 9000 §16) — used by all hysteria2 stream/datagram framing.

pub(super) fn varint_len(value: u64) -> usize {
    if value <= 63 {
        1
    } else if value <= 16383 {
        2
    } else if value <= 1_073_741_823 {
        4
    } else {
        8
    }
}

pub(super) fn write_varint(out: &mut Vec<u8>, value: u64) {
    if value <= 63 {
        out.push(value as u8);
    } else if value <= 16383 {
        out.extend_from_slice(&(value as u16 | 0x4000).to_be_bytes());
    } else if value <= 1_073_741_823 {
        out.extend_from_slice(&(value as u32 | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

pub(super) async fn read_varint_stream(recv: &mut crate::quic::QuicRecvStream) -> io::Result<u64> {
    let mut first = [0u8; 1];
    read_exact(recv, &mut first).await?;
    let len = 1usize << (first[0] >> 6);
    let mut value = (first[0] & 0x3f) as u64;
    for _ in 1..len {
        let mut b = [0u8; 1];
        read_exact(recv, &mut b).await?;
        value = (value << 8) | b[0] as u64;
    }
    Ok(value)
}

pub(super) async fn skip_bytes(
    recv: &mut crate::quic::QuicRecvStream,
    mut n: u64,
) -> io::Result<()> {
    let mut buf = [0u8; 512];
    while n > 0 {
        let chunk = n.min(buf.len() as u64) as usize;
        read_exact(recv, &mut buf[..chunk]).await?;
        n -= chunk as u64;
    }
    Ok(())
}

/// Random padding string from the padding alphabet
/// (`protocol/padding.go:7-24`), `max` exclusive like sing's range.
pub(super) fn random_padding(min: usize, max: usize) -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut rng = rand::rng();
    let n = rng.random_range(min..max);
    (0..n)
        .map(|_| CHARS[rng.random_range(0..CHARS.len())] as char)
        .collect()
}

/// TCP request bytes for one bi stream (`protocol/proxy.go:69-85`): frame
/// type `0x401`, address as a varint-length-prefixed string, random padding.
pub(super) fn encode_tcp_request(addr: &str) -> Vec<u8> {
    let padding = random_padding(TCP_PADDING_MIN, TCP_PADDING_MAX);
    let mut out = Vec::with_capacity(8 + addr.len() + padding.len());
    write_varint(&mut out, FRAME_TYPE_TCP_REQUEST);
    write_varint(&mut out, addr.len() as u64);
    out.extend_from_slice(addr.as_bytes());
    write_varint(&mut out, padding.len() as u64);
    out.extend_from_slice(padding.as_bytes());
    out
}

pub(super) type UdpInbound = crate::quic::defrag::Inbound<u32, SocksAddr>;

#[derive(Default)]
pub(super) struct AddrCache {
    raw: Vec<u8>,
    parsed: Option<SocksAddr>,
}

fn parse_udp_addr(raw: &[u8]) -> Option<SocksAddr> {
    let addr = std::str::from_utf8(raw).ok()?;
    Some(match addr.parse::<SocketAddr>() {
        Ok(SocketAddr::V4(addr)) => SocksAddr::V4(addr),
        Ok(SocketAddr::V6(addr)) => SocksAddr::V6(addr),
        Err(_) => {
            let (host, port) = addr.rsplit_once(':')?;
            if host.is_empty() || host.contains([':', '[', ']']) {
                return None;
            }
            SocksAddr::Domain(host.to_owned(), port.parse().ok()?)
        }
    })
}

#[cfg(test)]
pub(super) fn decode_udp_message(data: Bytes) -> Option<UdpInbound> {
    decode_udp_message_cached(data, None)
}

/// Decode a UDP message datagram (`protocol/proxy.go:195-221`).
pub(super) fn decode_udp_message_cached(
    data: Bytes,
    cache: Option<&mut AddrCache>,
) -> Option<UdpInbound> {
    if data.len() < 9 {
        return None;
    }
    let session_id = u32::from_be_bytes(data[0..4].try_into().expect("len checked"));
    let packet_id = u16::from_be_bytes(data[4..6].try_into().expect("len checked"));
    let frag_id = data[6];
    let frag_total = data[7];
    if frag_total == 0 || frag_id >= frag_total {
        return None;
    }
    // Address vstring: QUIC varint length + bytes.
    let first = data[8];
    let len_len = 1usize << (first >> 6);
    if data.len() < 8 + len_len {
        return None;
    }
    let mut addr_len = (first & 0x3f) as u64;
    for &b in &data[9..8 + len_len] {
        addr_len = (addr_len << 8) | b as u64;
    }
    if addr_len == 0 || addr_len > MAX_ADDRESS_LENGTH {
        return None;
    }
    let start = 8 + len_len;
    let addr_len = usize::try_from(addr_len).ok()?;
    let end = start.checked_add(addr_len)?;
    // The upstream parser requires at least one payload byte after the address.
    if data.len() <= end {
        return None;
    }
    let raw = &data[start..end];
    let addr = if let Some(cache) = cache {
        if cache.raw == raw
            && let Some(parsed) = &cache.parsed
        {
            parsed.clone()
        } else {
            let parsed = parse_udp_addr(raw)?;
            cache.raw.clear();
            cache.raw.extend_from_slice(raw);
            cache.parsed = Some(parsed.clone());
            parsed
        }
    } else {
        parse_udp_addr(raw)?
    };
    Some(UdpInbound {
        session_id,
        packet_id,
        frag_id,
        frag_total,
        addr,
        data: crate::quic::defrag::compact_payload(data, end),
    })
}

/// A cached address or a borrowed host and its formatted port suffix.
pub(super) type UdpAddress<'a> = [&'a str; 2];

pub(super) fn udp_header_len(addr: UdpAddress<'_>) -> usize {
    let len = addr[0].len() + addr[1].len();
    8 + varint_len(len as u64) + len
}

/// Encode one UDP message datagram (`protocol/proxy.go:180-193`).
pub(super) fn encode_udp_message(
    session_id: u32,
    packet_id: u16,
    frag_id: u8,
    frag_total: u8,
    addr: UdpAddress<'_>,
    data: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(udp_header_len(addr) + data.len());
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&packet_id.to_be_bytes());
    out.push(frag_id);
    out.push(frag_total);
    write_varint(&mut out, (addr[0].len() + addr[1].len()) as u64);
    for part in addr {
        out.extend_from_slice(part.as_bytes());
    }
    out.extend_from_slice(data);
    out
}

/// Build the datagram sequence for one UDP payload, fragmenting like sing's
/// `fragUDPMessage` (`packet.go:87-116`): every fragment repeats the full
/// header (address included — the no-address optimization is marked
/// "not work in hysteria" upstream).
pub(super) fn fragment_udp_message(
    session_id: u32,
    packet_id: u16,
    addr: UdpAddress<'_>,
    data: &[u8],
    max_datagram: usize,
) -> anyhow::Result<DatagramFrames> {
    let header = udp_header_len(addr);
    if header + data.len() <= max_datagram {
        let frame = encode_udp_message(session_id, packet_id, 0, 1, addr, data);
        return Ok(DatagramFrames::One(frame.into()));
    }
    let chunk = max_datagram.saturating_sub(header);
    if chunk == 0 {
        anyhow::bail!("datagram MTU {max_datagram} too small for the UDP message header");
    }
    let frag_total = data.len().div_ceil(chunk);
    if frag_total > u8::MAX as usize {
        anyhow::bail!("UDP payload {} bytes needs too many fragments", data.len());
    }
    let mut out = Vec::with_capacity(frag_total);
    for (frag_id, piece) in data.chunks(chunk).enumerate() {
        let frame = encode_udp_message(
            session_id,
            packet_id,
            frag_id as u8,
            frag_total as u8,
            addr,
            piece,
        );
        out.push(frame.into());
    }
    Ok(DatagramFrames::Many(out))
}

#[cfg(test)]
#[test]
fn cached_addresses_keep_unique_payload_in_place() {
    if crate::bootstrap::run_global_test_in_child(
        "proxy::hysteria2::wire::cached_addresses_keep_unique_payload_in_place",
    ) {
        return;
    }
    let mut cache = AddrCache::default();
    for (address, expected_allocs) in [
        ("192.0.2.1:53", 0),
        ("[2001:db8::1]:54", 0),
        ("example.org:55", 1),
    ] {
        let wire = encode_udp_message(1, 2, 0, 1, [address, ""], b"udp");
        let expected = parse_udp_addr(address.as_bytes()).unwrap();
        assert_eq!(
            decode_udp_message_cached(Bytes::copy_from_slice(&wire), Some(&mut cache))
                .unwrap()
                .addr,
            expected
        );
        let bad = encode_udp_message(1, 2, 0, 1, ["bad:addr:port", ""], b"x");
        assert!(decode_udp_message_cached(bad.into(), Some(&mut cache)).is_none());
        assert_eq!(cache.raw, address.as_bytes());
        assert_eq!(cache.parsed.as_ref(), Some(&expected));
        let frame = Bytes::copy_from_slice(&wire);
        assert!(frame.is_unique());
        let payload = frame.as_ptr().wrapping_add(frame.len() - 3);
        let region = stats_alloc::Region::new(crate::test_support::ALLOCATOR);
        let msg = decode_udp_message_cached(frame, Some(&mut cache)).unwrap();
        let delta = region.change();
        assert_eq!(
            (delta.allocations, delta.reallocations),
            (expected_allocs, 0),
            "cached decode allocations for {address}"
        );
        assert_eq!(msg.addr, expected);
        assert_eq!(msg.data.as_ptr(), payload);
        assert_eq!(msg.data.as_ref(), b"udp");
    }
}
