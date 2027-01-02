use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Ancillary bytes aligned for a native `cmsghdr` at offset zero.
#[repr(C)]
pub struct Control<const N: usize> {
    align: [libc::cmsghdr; 0],
    pub bytes: [u8; N],
}

impl<const N: usize> Default for Control<N> {
    fn default() -> Self {
        Self {
            align: [],
            bytes: [0; N],
        }
    }
}

/// The only writers supply native UDP ancillary integers or Linux pktinfo structures.
fn append<const N: usize, T: Copy>(
    control: &mut Control<N>,
    used: &mut usize,
    level: i32,
    kind: i32,
    value: T,
) {
    // SAFETY: CMSG macros compute lengths; the control array and each CMSG_SPACE offset
    // are cmsghdr-aligned. Copy the payload without assuming its alignment.
    unsafe {
        let space = libc::CMSG_SPACE(size_of::<T>() as _) as usize;
        let record = &mut control.bytes[*used..*used + space];
        record.fill(0);
        let h = record.as_mut_ptr().cast::<libc::cmsghdr>();
        (*h).cmsg_level = level;
        (*h).cmsg_type = kind;
        (*h).cmsg_len = libc::CMSG_LEN(size_of::<T>() as _) as _;
        libc::CMSG_DATA(h).cast::<T>().write_unaligned(value);
        *used += space;
    }
}

pub(in crate::udp) fn segment<const N: usize>(
    bytes: &mut Control<N>,
    used: &mut usize,
    stride: u16,
) {
    append(bytes, used, libc::SOL_UDP, libc::UDP_SEGMENT, stride);
}

pub(in crate::udp) fn encode(
    meta: &UdpTxMeta,
    bytes: &mut Control<FULL_CONTROL>,
) -> io::Result<usize> {
    let target = meta
        .peer
        .as_socket()
        .ok_or(io::ErrorKind::InvalidInput)?
        .ip()
        .to_canonical();
    let source = meta.local_ip.map(|v| v.to_canonical());
    let mut used = 0;
    if let Some(ecn) = meta.ecn {
        if ecn > 3 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let (level, kind) = if target.is_ipv4() {
            (libc::IPPROTO_IP, libc::IP_TOS)
        } else {
            (libc::IPPROTO_IPV6, libc::IPV6_TCLASS)
        };
        append(bytes, &mut used, level, kind, i32::from(ecn));
    }
    if source.is_some() || meta.ifindex != 0 {
        match target {
            IpAddr::V4(_) => {
                let IpAddr::V4(ip) = source.unwrap_or(Ipv4Addr::UNSPECIFIED.into()) else {
                    return Err(io::ErrorKind::InvalidInput.into());
                };
                let info = libc::in_pktinfo {
                    ipi_ifindex: meta
                        .ifindex
                        .try_into()
                        .map_err(|_| io::ErrorKind::InvalidInput)?,
                    ipi_spec_dst: libc::in_addr {
                        s_addr: u32::from_ne_bytes(ip.octets()),
                    },
                    ipi_addr: libc::in_addr { s_addr: 0 },
                };
                append(bytes, &mut used, libc::IPPROTO_IP, libc::IP_PKTINFO, info);
            }
            IpAddr::V6(_) => {
                let IpAddr::V6(ip) = source.unwrap_or(Ipv6Addr::UNSPECIFIED.into()) else {
                    return Err(io::ErrorKind::InvalidInput.into());
                };
                #[cfg(target_os = "android")]
                let ifindex =
                    i32::try_from(meta.ifindex).map_err(|_| io::ErrorKind::InvalidInput)?;
                #[cfg(not(target_os = "android"))]
                let ifindex = meta.ifindex;
                let info = libc::in6_pktinfo {
                    ipi6_ifindex: ifindex,
                    ipi6_addr: libc::in6_addr {
                        s6_addr: ip.octets(),
                    },
                };
                append(
                    bytes,
                    &mut used,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_PKTINFO,
                    info,
                );
            }
        }
    }
    Ok(used)
}

const MALFORMED: &str = "malformed_udp_cmsg";

fn local(meta: &mut UdpRxMeta, ip: IpAddr, index: u32) -> Result<(), &'static str> {
    let ip = ip.to_canonical();
    // A dual-stack socket may return both families' pktinfo for one IPv4 packet.
    if meta
        .local_ip
        .is_some_and(|old| old != ip || meta.ifindex != index)
    {
        return Err(MALFORMED);
    }
    meta.local_ip = Some(ip);
    meta.ifindex = index;
    Ok(())
}

#[inline]
pub(in crate::udp) fn decode(
    mut bytes: &[u8],
    mut meta: Option<&mut UdpRxMeta>,
) -> Result<Option<NonZeroU16>, &'static str> {
    // SAFETY: CMSG_LEN and CMSG_SPACE do integer alignment arithmetic only.
    let header = unsafe { libc::CMSG_LEN(0) } as usize;
    let mut stride = None;
    while !bytes.is_empty() {
        if bytes.len() < header {
            return Err(MALFORMED);
        }
        // SAFETY: a whole header fits; no alignment is assumed for borrowed input.
        let h = unsafe { bytes.as_ptr().cast::<libc::cmsghdr>().read_unaligned() };
        #[cfg(target_env = "musl")]
        let len = h.cmsg_len as usize;
        #[cfg(not(target_env = "musl"))]
        let len = h.cmsg_len;
        let data = bytes.get(header..len).ok_or(MALFORMED)?;
        if (h.cmsg_level, h.cmsg_type) == (libc::SOL_UDP, libc::UDP_GRO) {
            if stride.is_some() {
                return Err("duplicate_udp_gro");
            }
            let n = libc::c_int::from_ne_bytes(data.try_into().map_err(|_| "malformed_udp_gro")?);
            stride = Some(
                u16::try_from(n)
                    .ok()
                    .and_then(NonZeroU16::new)
                    .ok_or("invalid_udp_gro_stride")?,
            );
        } else if let Some(m) = meta.as_deref_mut() {
            match (h.cmsg_level, h.cmsg_type) {
                (libc::IPPROTO_IP, libc::IP_TOS) => {
                    let [tos] = data else { return Err(MALFORMED) };
                    m.ecn = Some(tos & 3);
                }
                (libc::IPPROTO_IPV6, libc::IPV6_TCLASS) => {
                    let tc = i32::from_ne_bytes(data.try_into().map_err(|_| MALFORMED)?);
                    m.ecn = Some(u8::try_from(tc).map_err(|_| MALFORMED)? & 3);
                }
                (libc::IPPROTO_IP, libc::IP_PKTINFO) => {
                    if data.len() != size_of::<libc::in_pktinfo>() {
                        return Err(MALFORMED);
                    }
                    // SAFETY: exact size, integer fields accept all bit patterns, no alignment required.
                    let i = unsafe { data.as_ptr().cast::<libc::in_pktinfo>().read_unaligned() };
                    local(
                        m,
                        Ipv4Addr::from(i.ipi_addr.s_addr.to_ne_bytes()).into(),
                        u32::try_from(i.ipi_ifindex).map_err(|_| MALFORMED)?,
                    )?;
                }
                (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
                    if data.len() != size_of::<libc::in6_pktinfo>() {
                        return Err(MALFORMED);
                    }
                    // SAFETY: exact size, integer fields accept all bit patterns, no alignment required.
                    let i = unsafe { data.as_ptr().cast::<libc::in6_pktinfo>().read_unaligned() };
                    #[cfg(target_os = "android")]
                    let index = u32::try_from(i.ipi6_ifindex).map_err(|_| MALFORMED)?;
                    #[cfg(not(target_os = "android"))]
                    let index = i.ipi6_ifindex;
                    local(m, Ipv6Addr::from(i.ipi6_addr.s6_addr).into(), index)?;
                }
                _ => {}
            }
        }
        if len == bytes.len() {
            break;
        }
        // SAFETY: the validated payload is bounded by the fixed control capacity.
        let space = unsafe { libc::CMSG_SPACE(data.len() as _) } as usize;
        bytes = bytes.get(space..).ok_or(MALFORMED)?;
    }
    Ok(stride)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_control_clears_reused_receive_header() {
        // SAFETY: a zero header denotes an empty message with no pointers.
        let mut msg: libc::mmsghdr = unsafe { std::mem::zeroed() };
        let mut iov = vector(&[]);
        let mut data = [0; 8];
        let mut addr = SockAddrStorage::zeroed();
        let mut control = Control::<32>::default();
        prepare_record(&mut msg, &mut iov, &mut data, &mut addr, &mut control.bytes);
        assert!(!msg.msg_hdr.msg_control.is_null());
        assert_eq!(msg.msg_hdr.msg_controllen, 32);
        prepare_record(&mut msg, &mut iov, &mut data, &mut addr, &mut []);
        assert_eq!(msg.msg_hdr.msg_controllen, 0);
        assert!(msg.msg_hdr.msg_control.is_null());
    }

    #[test]
    fn source_only_encodes_one_native_pktinfo_record() {
        let v4 = Ipv4Addr::new(127, 0, 0, 2);
        for ip in [
            IpAddr::V4(v4),
            v4.to_ipv6_mapped().into(),
            Ipv6Addr::LOCALHOST.into(),
        ] {
            let mut meta = UdpTxMeta::new(SocketAddr::new(ip, 9).into());
            meta.local_ip = Some(ip);
            meta.ifindex = 17;
            let mut c = Control::default();
            let n = encode(&meta, &mut c).unwrap();
            let (level, kind, size) = if ip.to_canonical().is_ipv4() {
                (
                    libc::IPPROTO_IP,
                    libc::IP_PKTINFO,
                    size_of::<libc::in_pktinfo>(),
                )
            } else {
                (
                    libc::IPPROTO_IPV6,
                    libc::IPV6_PKTINFO,
                    size_of::<libc::in6_pktinfo>(),
                )
            };
            // SAFETY: Control is aligned, and the exact single record extent and
            // header are checked before interpreting its unaligned integer fields.
            unsafe {
                assert_eq!(n, libc::CMSG_SPACE(size as _) as usize);
                let h = c.bytes.as_ptr().cast::<libc::cmsghdr>();
                assert_eq!(((*h).cmsg_level, (*h).cmsg_type), (level, kind));
                #[cfg(target_env = "musl")]
                let len = (*h).cmsg_len as usize;
                #[cfg(not(target_env = "musl"))]
                let len = (*h).cmsg_len;
                assert_eq!(len, libc::CMSG_LEN(size as _) as usize);
                if level == libc::IPPROTO_IP {
                    let i = libc::CMSG_DATA(h)
                        .cast::<libc::in_pktinfo>()
                        .read_unaligned();
                    assert_eq!(i.ipi_ifindex, 17);
                    assert_eq!(i.ipi_spec_dst.s_addr.to_ne_bytes(), v4.octets());
                    assert_eq!(i.ipi_addr.s_addr, 0);
                } else {
                    let i = libc::CMSG_DATA(h)
                        .cast::<libc::in6_pktinfo>()
                        .read_unaligned();
                    assert_eq!(i.ipi6_ifindex, 17);
                    assert_eq!(i.ipi6_addr.s6_addr, Ipv6Addr::LOCALHOST.octets());
                }
            }
            if level == libc::IPPROTO_IP || cfg!(target_os = "android") {
                meta.ifindex = u32::MAX;
                assert_eq!(
                    encode(&meta, &mut c).unwrap_err().kind(),
                    io::ErrorKind::InvalidInput
                );
            }
        }
    }

    #[test]
    fn reused_ecn_and_segment_records_match_fresh_control_bytes() {
        let peer = std::net::SocketAddr::from((Ipv6Addr::LOCALHOST, 9));
        let mut meta = UdpTxMeta::new(peer.into());
        meta.ecn = Some(3);
        let encode_both = |control: &mut Control<FULL_CONTROL>| {
            let mut used = encode(&meta, control).unwrap();
            segment(control, &mut used, 1200);
            used
        };
        let mut fresh = Control::default();
        let mut reused = Control::default();
        reused.bytes.fill(0xaa);
        let n = encode_both(&mut fresh);
        assert_eq!(encode_both(&mut reused), n);
        assert_eq!(reused.bytes[..n], fresh.bytes[..n]);
        assert!(reused.bytes[n..].iter().all(|&b| b == 0xaa));
    }

    fn record(data: &[u8]) -> Vec<u8> {
        let mut c = Control::<32>::default();
        let mut n = 0;
        match data.len() {
            4 => append(
                &mut c,
                &mut n,
                libc::SOL_UDP,
                libc::UDP_GRO,
                i32::from_ne_bytes(data.try_into().unwrap()),
            ),
            2 => append(
                &mut c,
                &mut n,
                libc::SOL_UDP,
                libc::UDP_GRO,
                u16::from_ne_bytes(data.try_into().unwrap()),
            ),
            _ => unreachable!(),
        };
        c.bytes[..n].to_vec()
    }

    #[test]
    fn gro_stride_rejects_truncation_duplicates_and_invalid_native_ints() {
        let good = record(&1137i32.to_ne_bytes());
        assert_eq!(decode(&good, None).unwrap().unwrap().get(), 1137);
        assert_eq!(decode(&[], None), Ok(None));
        assert_eq!(
            decode(&[good.as_slice(), &good].concat(), None),
            Err("duplicate_udp_gro")
        );
        for n in [0i32, -1, 65536] {
            assert_eq!(
                decode(&record(&n.to_ne_bytes()), None),
                Err("invalid_udp_gro_stride")
            );
        }
        assert_eq!(
            decode(&good[..size_of::<libc::cmsghdr>() - 1], None),
            Err(MALFORMED)
        );
        assert_eq!(
            decode(&record(&1137u16.to_ne_bytes()), None),
            Err("malformed_udp_gro")
        );
    }

    #[test]
    fn malformed_extended_control_is_rejected() {
        let mut c = Control::<128>::default();
        let mut used = 0;
        append(
            &mut c,
            &mut used,
            libc::IPPROTO_IPV6,
            libc::IPV6_PKTINFO,
            0u32,
        );
        let mut m = UdpRxMeta::default();
        assert_eq!(decode(&c.bytes[..used], Some(&mut m)), Err(MALFORMED));
    }
}
