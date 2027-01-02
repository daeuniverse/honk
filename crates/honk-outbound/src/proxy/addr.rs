//! SOCKS5-style address codec shared by the proxy handlers.
//!
//! Wire format (RFC 1928 address field):
//!
//! ```text
//! IPv4:   ATYP(0x01) | 4 octets  | port(2)
//! Domain: ATYP(0x03) | len(1)    | domain | port(2)
//! IPv6:   ATYP(0x04) | 16 octets | port(2)
//! ```
//!
//! The trojan, shadowsocks (+2022), AnyTLS, Juicity, and TUIC handlers use
//! this address-then-port layout; TUIC selects different ATYP bytes through
//! [`AtypScheme`]. VMess also reuses that numbering table but writes the port
//! first. VLESS keeps its own encoding and is deliberately not unified here.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::AsyncReadExt;

/// SOCKS5 (RFC 1928) ATYP bytes.
pub(crate) const ATYP_IPV4: u8 = 0x01;
pub(crate) const ATYP_DOMAIN: u8 = 0x03;
pub(crate) const ATYP_IPV6: u8 = 0x04;

pub(super) const MAX_SOCKS_ADDR_LEN: usize = 1 + 1 + u8::MAX as usize + 2;

/// Encode a SOCKS address on the stack, without allocating for a domain.
pub(super) fn encode_socks_addr(
    target: SocketAddr,
    domain: Option<&str>,
    out: &mut [u8; MAX_SOCKS_ADDR_LEN],
) -> io::Result<usize> {
    let end = match (domain, target) {
        (Some(name), _) => {
            if name.is_empty() || name.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "proxy target domain must contain 1..=255 bytes",
                ));
            }
            out[0] = ATYP_DOMAIN;
            out[1] = name.len() as u8;
            out[2..2 + name.len()].copy_from_slice(name.as_bytes());
            2 + name.len()
        }
        (None, SocketAddr::V4(addr)) => {
            out[0] = ATYP_IPV4;
            out[1..5].copy_from_slice(&addr.ip().octets());
            5
        }
        (None, SocketAddr::V6(addr)) => {
            out[0] = ATYP_IPV6;
            out[1..17].copy_from_slice(&addr.ip().octets());
            17
        }
    };
    out[end..end + 2].copy_from_slice(&target.port().to_be_bytes());
    Ok(end + 2)
}

/// The ATYP numbering of a protocol variant. The address layout (address
/// bytes followed by a 2-byte big-endian port) is identical across
/// protocols; only the type bytes differ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AtypScheme {
    pub(crate) ipv4: u8,
    pub(crate) domain: u8,
    pub(crate) ipv6: u8,
}

/// RFC 1928 / SOCKS5 numbering (trojan, shadowsocks, anytls, juicity, ...).
pub(crate) const ATYP_SOCKS5: AtypScheme = AtypScheme {
    ipv4: ATYP_IPV4,
    domain: ATYP_DOMAIN,
    ipv6: ATYP_IPV6,
};

/// sing socksaddr numbering used by TUIC.
pub(crate) const ATYP_SING: AtypScheme = AtypScheme {
    ipv4: 0x01,
    domain: 0x00,
    ipv6: 0x02,
};

/// A target address in SOCKS5-style form: either a socket address or a
/// domain name plus port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SocksAddr {
    V4(SocketAddrV4),
    V6(SocketAddrV6),
    Domain(String, u16),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum WireAddr<'a> {
    Ip(SocketAddr),
    Domain(&'a str, u16),
}

impl<'a> WireAddr<'a> {
    pub(super) fn decode(cursor: &mut &'a [u8], scheme: AtypScheme) -> io::Result<Self> {
        let atyp = take(cursor, 1)?[0];
        Self::body(atyp, cursor, scheme)
    }

    fn body(atyp: u8, cursor: &mut &'a [u8], scheme: AtypScheme) -> io::Result<Self> {
        if atyp == scheme.domain {
            let len = take(cursor, 1)?[0] as usize;
            if len == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "proxy wire domain is empty",
                ));
            }
            let name = std::str::from_utf8(take(cursor, len)?)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            return Ok(Self::Domain(
                name,
                u16::from_be_bytes(take(cursor, 2)?.try_into().unwrap()),
            ));
        }
        let ip = if atyp == scheme.ipv4 {
            Ipv4Addr::from(<[u8; 4]>::try_from(take(cursor, 4)?).unwrap()).into()
        } else if atyp == scheme.ipv6 {
            Ipv6Addr::from(<[u8; 16]>::try_from(take(cursor, 16)?).unwrap()).into()
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown address type {atyp:#x}"),
            ));
        };
        Ok(Self::Ip(SocketAddr::new(
            ip,
            u16::from_be_bytes(take(cursor, 2)?.try_into().unwrap()),
        )))
    }
}

impl From<WireAddr<'_>> for SocksAddr {
    fn from(value: WireAddr<'_>) -> Self {
        match value {
            WireAddr::Ip(SocketAddr::V4(ip)) => Self::V4(ip),
            WireAddr::Ip(SocketAddr::V6(ip)) => Self::V6(ip),
            WireAddr::Domain(name, port) => Self::Domain(name.to_owned(), port),
        }
    }
}

impl SocksAddr {
    pub(crate) fn reply_peer(
        &self,
        dialed: Option<&str>,
        target: SocketAddr,
        ports: &ReplyPorts,
    ) -> Option<SocketAddr> {
        match self {
            Self::V4(peer) => Some((*peer).into()),
            Self::V6(peer) => Some((*peer).into()),
            Self::Domain(name, port) => ports.bind(dialed).peer(target, name, *port),
        }
    }

    /// A domain override takes precedence over the IP form; the port always
    /// comes from `target`.
    pub(crate) fn new(target: SocketAddr, target_domain: Option<&str>) -> io::Result<Self> {
        if let Some(domain) = target_domain {
            if domain.is_empty() || domain.len() > u8::MAX as usize {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "proxy target domain must contain 1..=255 bytes",
                ));
            }
            return Ok(SocksAddr::Domain(domain.to_string(), target.port()));
        }
        Ok(match target {
            SocketAddr::V4(v4) => SocksAddr::V4(v4),
            SocketAddr::V6(v6) => SocksAddr::V6(v6),
        })
    }

    /// Length of the encoded form in bytes (same for every ATYP scheme).
    pub(crate) fn encoded_len(&self) -> usize {
        match self {
            SocksAddr::V4(_) => 1 + 4 + 2,
            SocksAddr::V6(_) => 1 + 16 + 2,
            SocksAddr::Domain(d, _) => 1 + 1 + d.len() + 2,
        }
    }

    /// Append the SOCKS5-ATYP encoding to `out`.
    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        self.encode_with(out, ATYP_SOCKS5);
    }

    /// Append the encoding under a non-SOCKS5 ATYP numbering (VMess, TUIC).
    pub(crate) fn encode_with(&self, out: &mut Vec<u8>, scheme: AtypScheme) {
        match self {
            SocksAddr::V4(v4) => {
                out.push(scheme.ipv4);
                out.extend_from_slice(&v4.ip().octets());
                out.extend_from_slice(&v4.port().to_be_bytes());
            }
            SocksAddr::V6(v6) => {
                out.push(scheme.ipv6);
                out.extend_from_slice(&v6.ip().octets());
                out.extend_from_slice(&v6.port().to_be_bytes());
            }
            SocksAddr::Domain(domain, port) => {
                assert!(
                    !domain.is_empty() && domain.len() <= u8::MAX as usize,
                    "proxy wire domain must contain 1..=255 bytes"
                );
                out.push(scheme.domain);
                out.push(domain.len() as u8);
                out.extend_from_slice(domain.as_bytes());
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
    }

    /// SOCKS5-ATYP encoding as a fresh vector.
    pub(crate) fn to_vec(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.encode(&mut out);
        out
    }

    /// Decode an address under the given ATYP numbering, advancing the
    /// cursor past it.
    pub(crate) fn decode_with(cursor: &mut &[u8], scheme: AtypScheme) -> io::Result<Self> {
        WireAddr::decode(cursor, scheme).map(Into::into)
    }

    /// Read the body of an address whose ATYP byte was already consumed,
    /// under the given ATYP numbering.
    pub(crate) async fn read_body<R: AsyncReadExt + Unpin>(
        atyp: u8,
        rd: &mut R,
        scheme: AtypScheme,
    ) -> io::Result<Self> {
        let mut body = [0u8; 1 + u8::MAX as usize + 2];
        let (start, end) = if atyp == scheme.ipv4 {
            (0, 6)
        } else if atyp == scheme.ipv6 {
            (0, 18)
        } else if atyp == scheme.domain {
            body[0] = rd.read_u8().await?;
            (1, 1 + usize::from(body[0]) + 2)
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown address type {atyp:#x}"),
            ));
        };
        rd.read_exact(&mut body[start..end]).await?;
        WireAddr::body(atyp, &mut &body[..end], scheme).map(Into::into)
    }
}

/// Take `n` bytes off the front of `cursor`.
fn take<'a>(cursor: &mut &'a [u8], n: usize) -> io::Result<&'a [u8]> {
    if cursor.len() < n {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "short address",
        ));
    }
    let (head, tail) = cursor.split_at(n);
    *cursor = tail;
    Ok(head)
}

/// Encode `target` (+ optional domain override) as SOCKS5-style wire bytes.
pub(crate) fn encode_address(
    target: SocketAddr,
    target_domain: Option<&str>,
) -> io::Result<Vec<u8>> {
    Ok(SocksAddr::new(target, target_domain)?.to_vec())
}

/// The name a shared association may put on the wire for one datagram: only
/// the one it was dialed by. sing-box 1.12.4 fixes its outbound's form by the
/// first destination, and a different name later tears the association down
/// (or black-holes it, for Shadowsocks), so any other name goes out as the
/// numeric `target`.
pub(crate) fn dialed_name<'a>(dialed: Option<&str>, domain: Option<&'a str>) -> Option<&'a str> {
    domain.filter(|name| dialed == Some(*name))
}

/// The real peer a reply naming `domain:port` stands for: `target` when that
/// is the name the association was dialed by, otherwise `None` and the caller
/// drops the frame, since any other name would need DNS. The match is
/// ASCII-case-insensitive, unlike the exact [`dialed_name`] on the send side,
/// because servers may fold the case of a name they echo.
pub(crate) fn dialed_domain_peer(
    dialed: Option<&str>,
    target: SocketAddr,
    domain: impl AsRef<[u8]>,
    port: u16,
) -> Option<SocketAddr> {
    (port == target.port() && dialed?.as_bytes().eq_ignore_ascii_case(domain.as_ref()))
        .then_some(target)
}

#[derive(Debug, Default)]
pub(crate) struct ReplyPorts(AtomicBool);

impl ReplyPorts {
    pub(crate) fn enable(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    pub(crate) fn bind<'a>(&self, name: Option<&'a str>) -> ReplyDomain<'a> {
        ReplyDomain {
            name,
            hopping: self.0.load(Ordering::Relaxed),
        }
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct ReplyDomain<'a> {
    pub(crate) name: Option<&'a str>,
    pub(crate) hopping: bool,
}

impl ReplyDomain<'_> {
    pub(crate) fn peer(
        self,
        mut target: SocketAddr,
        domain: impl AsRef<[u8]>,
        port: u16,
    ) -> Option<SocketAddr> {
        // The hopping filter checks the wire port before normalizing its QUIC peer.
        if self.hopping {
            target.set_port(port);
        }
        dialed_domain_peer(self.name, target, domain, port)
    }
}

#[derive(Debug, thiserror::Error)]
#[error("unknown address type {0:#x}")]
pub(super) struct UnknownReplyAddressType(pub(super) u8);

#[cfg(test)]
mod tests {
    use super::*;

    fn v4_addr() -> SocksAddr {
        SocksAddr::V4(SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, 34), 80))
    }

    fn decode_socks5(cursor: &mut &[u8]) -> io::Result<SocksAddr> {
        SocksAddr::decode_with(cursor, ATYP_SOCKS5)
    }

    #[test]
    fn test_encode_ipv4() {
        assert_eq!(
            encode_address("93.184.216.34:80".parse().unwrap(), None).unwrap(),
            vec![0x01, 93, 184, 216, 34, 0x00, 0x50]
        );
    }

    #[test]
    fn test_encode_ipv6() {
        let encoded = encode_address("[2001:db8::1]:8080".parse().unwrap(), None).unwrap();
        assert_eq!(encoded[0], 0x04);
        assert_eq!(
            &encoded[1..17],
            &[
                0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x01,
            ]
        );
        assert_eq!(&encoded[17..19], &[0x1f, 0x90]);
        assert_eq!(encoded.len(), 19);
    }

    #[test]
    fn test_encode_domain() {
        let encoded =
            encode_address("127.0.0.1:443".parse().unwrap(), Some("example.com")).unwrap();
        assert_eq!(encoded[0], 0x03);
        assert_eq!(encoded[1], 11);
        assert_eq!(&encoded[2..13], b"example.com");
        assert_eq!(&encoded[13..15], &[0x01, 0xbb]);
        assert_eq!(encoded.len(), 15);
    }

    #[test]
    fn test_encode_enforces_domain_length_bounds() {
        let target = "127.0.0.1:443".parse().unwrap();
        let maximum = encode_address(target, Some(&"x".repeat(255))).unwrap();
        assert_eq!(maximum.len(), 259);
        assert_eq!(maximum[1], 255);
        assert!(encode_address(target, Some("")).is_err());
        assert!(encode_address(target, Some(&"x".repeat(256))).is_err());
    }

    #[test]
    #[should_panic(expected = "proxy wire domain must contain 1..=255 bytes")]
    fn test_encode_rejects_directly_constructed_oversized_domain() {
        SocksAddr::Domain("x".repeat(256), 443).to_vec();
    }

    #[test]
    #[cfg(feature = "rprx")]
    fn test_encode_vmess_atyp() {
        use crate::proxy::vmess::ATYP_VMESS;
        // VMess uses the V2Ray ATYP numbering: domain = 0x02, IPv6 = 0x03.
        let domain = SocksAddr::Domain("example.com".to_string(), 443);
        let mut buf = Vec::new();
        domain.encode_with(&mut buf, ATYP_VMESS);
        assert_eq!(buf[0], 0x02);
        assert_eq!(buf[1], 11);
        assert_eq!(&buf[2..13], b"example.com");
        assert_eq!(&buf[13..15], &[0x01, 0xbb]);

        let v6 = SocksAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
            8080,
            0,
            0,
        ));
        let mut buf = Vec::new();
        v6.encode_with(&mut buf, ATYP_VMESS);
        assert_eq!(buf[0], 0x03);
        assert_eq!(buf.len(), 19);

        let mut buf = Vec::new();
        v4_addr().encode_with(&mut buf, ATYP_VMESS);
        assert_eq!(buf[0], 0x01);
        assert_eq!(buf.len(), 7);
    }

    #[test]
    fn test_codec_roundtrip() {
        let cases = [
            v4_addr(),
            SocksAddr::V6(SocketAddrV6::new(
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
                443,
                0,
                0,
            )),
            SocksAddr::Domain("example.com".to_string(), 8080),
        ];
        for addr in cases {
            let mut buf = Vec::new();
            addr.encode(&mut buf);
            assert_eq!(buf.len(), addr.encoded_len());
            let mut cursor = &buf[..];
            let decoded = decode_socks5(&mut cursor).unwrap();
            assert_eq!(decoded, addr);
            assert!(cursor.is_empty());
        }
    }

    #[test]
    fn test_decode_truncated() {
        assert!(decode_socks5(&mut &[0x01, 1][..]).is_err());
        assert!(decode_socks5(&mut &[0x03, 11, 0x65][..]).is_err());
        assert!(decode_socks5(&mut &[0x04, 1, 2][..]).is_err());
        assert!(decode_socks5(&mut &[0x05, 1, 2][..]).is_err());
        assert!(decode_socks5(&mut &[][..]).is_err());
        assert!(decode_socks5(&mut &[0x03, 0, 0, 0][..]).is_err());
    }

    #[tokio::test]
    async fn stream_numeric_address_no_heap() {
        if crate::bootstrap::run_global_test_in_child(
            "proxy::addr::tests::stream_numeric_address_no_heap",
        ) {
            return;
        }
        for scheme in [ATYP_SOCKS5, ATYP_SING] {
            for address in [
                v4_addr(),
                SocksAddr::V6("[2001:db8::17]:853".parse().unwrap()),
            ] {
                let mut encoded = Vec::new();
                address.encode_with(&mut encoded, scheme);
                encoded.push(0xae);
                let mut src = &encoded[1..];
                let region = stats_alloc::Region::new(crate::test_support::ALLOCATOR);
                let got = SocksAddr::read_body(encoded[0], &mut src, scheme)
                    .await
                    .unwrap();
                let delta = region.change();
                assert_eq!(
                    (delta.allocations, delta.reallocations),
                    (0, 0),
                    "numeric stream address allocated"
                );
                assert_eq!(got, address);
                assert_eq!(src, &[0xae]);
            }
        }
    }

    #[tokio::test]
    async fn streamed_sing_addresses_preserve_length_and_errors() {
        let scheme = ATYP_SING;
        let address = SocksAddr::Domain("a".repeat(255), 65535);
        let mut wire = address.to_vec();
        wire.push(0xfa);
        let mut rd = &wire[1..];
        assert_eq!(
            SocksAddr::read_body(scheme.domain, &mut rd, scheme)
                .await
                .unwrap(),
            address
        );
        assert_eq!(rd, &[0xfa]);
        for (atyp, mut body, kind) in [
            (scheme.ipv4, &[0; 5][..], io::ErrorKind::UnexpectedEof),
            (scheme.ipv6, &[0; 17], io::ErrorKind::UnexpectedEof),
            (scheme.domain, &[], io::ErrorKind::UnexpectedEof),
            (scheme.domain, &[1, b'x', 0], io::ErrorKind::UnexpectedEof),
            (scheme.domain, &[0, 0, 0], io::ErrorKind::InvalidData),
            (scheme.domain, &[1, 0xff, 0, 1], io::ErrorKind::InvalidData),
            (0x83, &[], io::ErrorKind::InvalidData),
        ] {
            assert_eq!(
                SocksAddr::read_body(atyp, &mut body, scheme)
                    .await
                    .unwrap_err()
                    .kind(),
                kind
            );
        }
    }

    #[tokio::test]
    async fn test_read_body() {
        let addr = SocksAddr::Domain("example.com".to_string(), 443);
        let mut buf = Vec::new();
        addr.encode(&mut buf);
        let mut slice = &buf[1..];
        let read = SocksAddr::read_body(buf[0], &mut slice, ATYP_SOCKS5)
            .await
            .unwrap();
        assert_eq!(read, addr);

        // Truncated stream body fails.
        let mut short = &buf[1..buf.len() - 1];
        assert!(
            SocksAddr::read_body(buf[0], &mut short, ATYP_SOCKS5)
                .await
                .is_err()
        );
        // Unknown ATYP fails.
        let mut bad = &[1u8, 2][..];
        assert!(
            SocksAddr::read_body(0x05, &mut bad, ATYP_SOCKS5)
                .await
                .is_err()
        );
    }

    #[test]
    fn dialed_domain_peer_projects_only_the_dialed_name_and_port() {
        let target: SocketAddr = "93.184.216.34:443".parse().unwrap();
        let project = |dialed, domain: &str, port| dialed_domain_peer(dialed, target, domain, port);
        assert_eq!(
            project(Some("Example.COM"), "example.com", 443),
            Some(target)
        );
        assert_eq!(project(Some("example.com"), "other.example", 443), None);
        assert_eq!(project(Some("example.com"), "example.com", 80), None);
        assert_eq!(project(None, "example.com", 443), None);
        assert_eq!(
            dialed_domain_peer(Some("example.com"), target, b"EXAMPLE.com", 443),
            Some(target)
        );
    }
}
