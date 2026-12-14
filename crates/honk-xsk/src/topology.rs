//! Read-only capture layout, startup default-route safety and RTNL identity watches.
//!
//! Physical XDP ignores carrier and unrelated device changes. TUN separately proves
//! its owned link, addresses, exact RPDB rules and capture routes.

use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::time::{Duration, Instant};

use honk_netstack::{MemoryBudget, MemoryReservation};

use crate::rtnl::{
    TailPolicy, TopologyDrain,
    TopologyDrain::{Drained, More},
    attributes, drain_sync, drain_watch, join_group, messages, netns_cookie, open_route_socket,
    raw_attributes, recv_kernel_nonblocking as receive_netlink, send_kernel, wait_netlink,
};

mod auxiliary;
mod capture;
mod tun;

mod framing;
pub use auxiliary::{AuxLinkInfo, AuxLinkWatch, HostLinkChange};
pub use capture::*;
pub use framing::HostFraming;
pub use tun::*;

const ARPHRD_RAWIP: u16 = 519;
const IFLA_GSO_IPV4_MAX_SIZE: u16 = 63;
const IFLA_GRO_IPV4_MAX_SIZE: u16 = 64;
const LEGACY_OFFLOAD_MAX_SIZE: u32 = 65_536;
const IFLA_TUN_NUM_QUEUES: u16 = 8;
const IFLA_TUN_NUM_DISABLED_QUEUES: u16 = 9;
const NLA_F_NET_BYTEORDER: u16 = 1 << 14;
const NLA_TYPE_MASK: u16 = 0x3fff;

type InterfaceName = [u8; 16];
const MAX_TUNNEL_IDENTITY: usize = 1024;
const MAX_OBJECTS: usize = 65_536;
const RTNL_BUFFER_BYTES: usize = 65_536;
const DUMP_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_DUMP_ATTEMPTS: usize = 8;
const NLM_F_DUMP_INTR: u16 = 0x10;
const DUMP_INTERRUPTED: &str = "topology changed or dump was interrupted during admission";
const RTM_GETNEXTHOP: u16 = 106;
pub(crate) const MAX_BROADCASTS: usize = 64;

pub(crate) fn auxiliary_up(ifindex: u32) -> io::Result<bool> {
    with_startup_dump(|dump| {
        let mut observed = Snapshot::default();
        dump.append(1, libc::RTM_GETLINK, 16, &mut observed)?;
        observed
            .links
            .iter()
            .find(|link| link.index == ifindex)
            .map(|link| link.flags & libc::IFF_UP as u32 != 0)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::ENODEV))
    })
}

struct CaptureBuffer {
    bytes: Box<[u8]>,
    // Field drop order keeps the charge until the backing storage is freed.
    _memory: MemoryReservation,
}

impl CaptureBuffer {
    fn new(budget: &Arc<MemoryBudget>) -> io::Result<Self> {
        let memory = budget.reserve(RTNL_BUFFER_BYTES).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::OutOfMemory,
                "capture RTNL buffer budget exhausted",
            )
        })?;
        Ok(Self {
            bytes: vec![0; RTNL_BUFFER_BYTES].into_boxed_slice(),
            _memory: memory,
        })
    }
}

fn unsupported(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, message)
}

fn malformed(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn u32_at(bytes: &[u8], offset: usize) -> io::Result<u32> {
    Ok(u32::from_ne_bytes(
        bytes
            .get(offset..offset + 4)
            .ok_or_else(|| malformed("short routing integer"))?
            .try_into()
            .unwrap(),
    ))
}

fn unicast_source(family: u8, bytes: &[u8]) -> io::Result<bool> {
    let address = ip_address(family, bytes)?;
    Ok(!address.is_loopback()
        && !address.is_unspecified()
        && !address.is_multicast()
        && !matches!(address, IpAddr::V4(ip) if ip.is_broadcast()))
}

fn interface_name(bytes: &[u8]) -> io::Result<[u8; 16]> {
    if bytes.is_empty() || bytes.len() >= 16 || bytes.contains(&0) {
        return Err(malformed("invalid topology interface name"));
    }
    let mut name = [0; 16];
    name[..bytes.len()].copy_from_slice(bytes);
    Ok(name)
}

fn netlink_name(bytes: &[u8]) -> io::Result<[u8; 16]> {
    let Some((&0, name)) = bytes.split_last() else {
        return Err(malformed("unterminated topology interface name"));
    };
    interface_name(name)
}

fn ip_address(family: u8, bytes: &[u8]) -> io::Result<IpAddr> {
    match (family, bytes.len()) {
        (2, 4) => Ok(IpAddr::from(<[u8; 4]>::try_from(bytes).unwrap())),
        (10, 16) => Ok(IpAddr::from(<[u8; 16]>::try_from(bytes).unwrap())),
        _ => Err(malformed("invalid topology address extent")),
    }
}

fn unspecified(family: u8) -> Option<IpAddr> {
    match family {
        2 => Some(Ipv4Addr::UNSPECIFIED.into()),
        10 => Some(Ipv6Addr::UNSPECIFIED.into()),
        _ => None,
    }
}

fn network_address(address: IpAddr, prefix: u8) -> bool {
    match address {
        IpAddr::V4(ip) => {
            prefix <= 32 && u32::from(ip).checked_shl(prefix.into()).unwrap_or(0) == 0
        }
        IpAddr::V6(ip) => {
            prefix <= 128 && u128::from(ip).checked_shl(prefix.into()).unwrap_or(0) == 0
        }
    }
}

fn exact_u32(bytes: &[u8]) -> io::Result<u32> {
    let value = bytes
        .try_into()
        .map_err(|_| malformed("invalid topology integer extent"))?;
    Ok(u32::from_ne_bytes(value))
}

fn unique_attribute(seen: &mut u64, kind: u16) -> io::Result<()> {
    if kind < 64 {
        let bit = 1u64 << kind;
        if *seen & bit != 0 {
            return Err(malformed("duplicate topology attribute"));
        }
        *seen |= bit;
    }
    Ok(())
}

enum RouteWatch {
    None,
    LinkAndAddr,
    Full,
}

fn route_socket(watch: RouteWatch) -> io::Result<OwnedFd> {
    // nl_groups is a bit mask, unlike NETLINK_ADD_MEMBERSHIP below.
    let groups = match watch {
        RouteWatch::None => 0,
        RouteWatch::LinkAndAddr => 0x111,
        RouteWatch::Full => 0x5d1,
    };
    let fd = open_route_socket(true, groups)?;
    if matches!(watch, RouteWatch::Full) {
        join_group(fd.as_fd(), libc::RTNLGRP_IPV6_RULE)?;
    }
    Ok(fd)
}

fn notification(fd: BorrowedFd<'_>, buffer: &mut [u8]) -> io::Result<Option<usize>> {
    match receive_netlink(fd, buffer, "invalid topology notification sender") {
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
        result => result.map(Some),
    }
}

struct TopologyDump<'a> {
    fd: BorrowedFd<'a>,
    deadline: Instant,
    buffer: &'a mut [u8],
}

impl TopologyDump<'_> {
    fn snapshot(&mut self) -> io::Result<Snapshot> {
        let mut snapshot = Snapshot::default();
        for (sequence, kind, body_len) in [(1, 18, 16), (2, 22, 8), (3, 34, 12), (4, 26, 12)] {
            self.append(sequence, kind, body_len, &mut snapshot)?;
        }
        Ok(snapshot)
    }

    fn append(
        &mut self,
        sequence: u32,
        kind: u16,
        body_len: usize,
        snapshot: &mut Snapshot,
    ) -> io::Result<()> {
        self.request(sequence, kind, &[0; 16][..body_len], |message, body| {
            snapshot.push(message, body)
        })
    }

    fn request(
        &mut self,
        sequence: u32,
        kind: u16,
        request_body: &[u8],
        mut receive: impl FnMut(u16, &[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let (fd, deadline, buffer) = (self.fd, self.deadline, &mut *self.buffer);
        let mut request = [0u8; 36];
        let length = 16 + request_body.len();
        request[..4].copy_from_slice(&(length as u32).to_ne_bytes());
        request[4..6].copy_from_slice(&kind.to_ne_bytes());
        request[6..8].copy_from_slice(&0x301u16.to_ne_bytes());
        request[8..12].copy_from_slice(&sequence.to_ne_bytes());
        request[16..length].copy_from_slice(request_body);
        loop {
            check_dump_deadline(deadline)?;
            match send_kernel(fd, &request[..length], true) {
                Ok(n) if n == length => break,
                Ok(_) => return Err(malformed("short topology dump request")),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    wait_netlink(fd, libc::POLLOUT, deadline)?;
                }
                Err(error) => return Err(error),
            }
        }
        loop {
            check_dump_deadline(deadline)?;
            wait_netlink(fd, libc::POLLIN, deadline)?;
            check_dump_deadline(deadline)?;
            let length = match receive_netlink(fd, buffer, "invalid topology dump sender or extent")
            {
                Ok(length) => length,
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                Err(error) => return Err(error),
            };
            if dump_datagram(&buffer[..length], sequence, kind, &mut receive)? {
                return Ok(());
            }
        }
    }
}

fn with_startup_dump<T>(run: impl FnMut(&mut TopologyDump<'_>) -> io::Result<T>) -> io::Result<T> {
    with_topology_dump(
        None,
        Instant::now() + DUMP_TIMEOUT,
        &mut [0; RTNL_BUFFER_BYTES],
        run,
    )
}

fn with_topology_dump<T>(
    expected_cookie: Option<u64>,
    deadline: Instant,
    buffer: &mut [u8],
    run: impl FnMut(&mut TopologyDump<'_>) -> io::Result<T>,
) -> io::Result<T> {
    with_topology_dump_socket(
        expected_cookie,
        deadline,
        buffer,
        || {
            let fd = route_socket(RouteWatch::None)?;
            let cookie = netns_cookie(fd.as_fd())?;
            Ok((fd, cookie))
        },
        run,
    )
}

#[derive(Debug)]
struct InterruptedDump;

impl std::fmt::Display for InterruptedDump {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(DUMP_INTERRUPTED)
    }
}

impl std::error::Error for InterruptedDump {}

fn with_topology_dump_socket<T>(
    mut expected_cookie: Option<u64>,
    deadline: Instant,
    buffer: &mut [u8],
    mut open: impl FnMut() -> io::Result<(OwnedFd, u64)>,
    mut run: impl FnMut(&mut TopologyDump<'_>) -> io::Result<T>,
) -> io::Result<T> {
    check_dump_deadline(deadline)?;
    for attempt in 0..MAX_DUMP_ATTEMPTS {
        if attempt != 0 && Instant::now() >= deadline {
            break;
        }
        let (fd, cookie) = open()?;
        if *expected_cookie.get_or_insert(cookie) != cookie {
            return Err(malformed("topology dump crossed network namespaces"));
        }
        let result = run(&mut TopologyDump {
            fd: fd.as_fd(),
            deadline,
            buffer,
        });
        // The kernel can still be dumping into an interrupted socket.
        drop(fd);
        match result.and_then(|value| check_dump_deadline(deadline).map(|()| value)) {
            Err(error)
                if error
                    .get_ref()
                    .is_some_and(|cause| cause.is::<InterruptedDump>()) =>
            {
                continue;
            }
            Err(error)
                if attempt != 0
                    && error.kind() == io::ErrorKind::TimedOut
                    && error.raw_os_error().is_none()
                    && Instant::now() >= deadline =>
            {
                break;
            }
            other => return other,
        }
    }
    Err(unsupported(DUMP_INTERRUPTED))
}

fn check_dump_deadline(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "topology dump deadline expired",
        ));
    }
    Ok(())
}

fn dump_datagram(
    bytes: &[u8],
    sequence: u32,
    kind: u16,
    mut receive: impl FnMut(u16, &[u8]) -> io::Result<()>,
) -> io::Result<bool> {
    let mut done = false;
    for message in messages(bytes, TailPolicy::AllowUnpaddedTail) {
        let message = message?;
        if message.seq != sequence {
            return Err(unsupported(DUMP_INTERRUPTED));
        }
        let interrupted = message.flags & NLM_F_DUMP_INTR != 0;
        let body = message.body;
        match message.kind {
            2 => {
                let errno = u32_at(body, 0)? as i32;
                if errno != 0 {
                    return Err(io::Error::from_raw_os_error(
                        errno
                            .checked_neg()
                            .ok_or_else(|| malformed("invalid topology errno"))?,
                    ));
                }
            }
            3 => {
                if !body.is_empty() {
                    let status = u32_at(body, 0)? as i32;
                    if status != 0 && !(interrupted && status == -libc::EINTR) {
                        return Err(malformed("failed topology dump completion"));
                    }
                }
                done = true;
            }
            4 => return Err(malformed("topology netlink overrun")),
            _ if !done && message.kind == kind - 2 && message.flags & 2 != 0 => {
                if !interrupted {
                    receive(message.kind, body)?;
                }
            }
            _ => return Err(malformed("unexpected topology dump message")),
        }
        if interrupted {
            return Err(io::Error::new(io::ErrorKind::Interrupted, InterruptedDump));
        }
    }
    Ok(done)
}

#[derive(Default)]
struct Snapshot {
    links: Vec<Link>,
    addresses: Vec<Address>,
    rules: Vec<Rule>,
    routes: Vec<Route>,
    nexthops: Vec<Nexthop>,
    tunnel_identity_target: Option<InterfaceName>,
    tunnel_identity: Option<Arc<[u8]>>,
}

#[derive(Clone)]
struct Link {
    index: u32,
    loopback: bool,
    name: Option<[u8; 16]>,
    mtu: Option<u32>,
    tx_queue_len: Option<u32>,
    kind: Option<[u8; 16]>,
    flags: u32,
    master: u32,
    arphrd: u16,
    parent: u32,
    foreign_parent: bool,
    mac: [u8; 6],
    rx_queues: u32,
    tx_queues: u32,
    vlan: Option<(u16, u16)>,
    bond: Option<(u8, u8)>,
    tun_queues: Option<u32>,
    tun_disabled_queues: Option<u32>,
    big_tcp: bool,
    has_hardware_address: bool,
    address_len: u16,
    tunnel_lower: Option<u32>,
    tunnel: Option<FixedTunnel>,
}

#[derive(Clone, Copy)]
struct FixedTunnel {
    carrier: u32,
    local: IpAddr,
    remote: IpAddr,
}

fn tunnel_kind(arphrd: u16) -> Option<&'static [u8]> {
    Some(match arphrd {
        libc::ARPHRD_TUNNEL => b"ipip",
        libc::ARPHRD_TUNNEL6 => b"ip6tnl",
        libc::ARPHRD_SIT => b"sit",
        libc::ARPHRD_IPGRE => b"gre",
        _ => return None,
    })
}

// IFLA_INFO_DATA attribute 1 is a lower ifindex only for these families.
fn has_tunnel_lower(kind: &[u8]) -> bool {
    matches!(
        kind,
        b"ipip"
            | b"ip6tnl"
            | b"sit"
            | b"gre"
            | b"ip6gre"
            | b"gretap"
            | b"ip6gretap"
            | b"erspan"
            | b"ip6erspan"
            | b"vti"
            | b"vti6"
    )
}

fn fixed_tunnel(
    link: &mut Link,
    parent: Option<u32>,
    address: Option<&[u8]>,
    data: Option<&[u8]>,
    valid_info: bool,
) -> Option<FixedTunnel> {
    let name = link.kind.unwrap_or_default();
    let kind = std::ffi::CStr::from_bytes_until_nul(&name).ok()?.to_bytes();
    if !has_tunnel_lower(kind) {
        if tunnel_kind(link.arphrd).is_some() {
            link.tunnel_lower = Some(0);
        }
        return None;
    }
    // A malformed tunnel dump must not turn a reachable carrier into a proved leaf.
    link.tunnel_lower = Some(0);
    if !valid_info {
        return None;
    }
    let data = data?;
    let encap_type = match kind {
        b"gre" => Some(14),                       // IFLA_GRE_ENCAP_TYPE
        b"ipip" | b"ip6tnl" | b"sit" => Some(15), // IFLA_IPTUN_ENCAP_TYPE
        _ => None,
    };
    let family = if kind == b"ip6tnl" { 10 } else { 2 };
    let (local_attr, remote_attr, metadata) = if kind == b"gre" {
        (6, 7, 18)
    } else {
        (2, 3, 19)
    };
    let (mut lower, mut local, mut remote) = (None, None, None);
    let mut seen = 0;
    let mut fixed = true;
    raw_attributes(data, |raw, v| {
        let n = raw & NLA_TYPE_MASK;
        unique_attribute(&mut seen, n)?;
        match n {
            1 if raw == n => lower = Some(exact_u32(v)?),
            1 => return Err(malformed("invalid tunnel carrier attribute")),
            n if n == local_attr => local = Some(v),
            n if n == remote_attr => remote = Some(v),
            n if n == metadata => fixed = false,
            n if Some(n) == encap_type => {
                let value = v
                    .try_into()
                    .map_err(|_| malformed("invalid tunnel encapsulation type length"))?;
                fixed &= raw == n && u16::from_ne_bytes(value) == 0;
            }
            // Fixed SIT dumps include the default 2002::/16, relay 0/0 even without a 6rd configuration.
            8 if kind == b"sit" => fixed &= v == [0, 0],
            11 if kind == b"sit" => {
                fixed &= v == Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0).octets()
            }
            12 if kind == b"sit" => fixed &= v == [0; 4],
            13 if kind == b"sit" => fixed &= v == 16u16.to_ne_bytes(),
            14 if kind == b"sit" => fixed &= v == [0; 2],
            _ => (),
        }
        Ok(())
    })
    .ok()?;
    if let Some(lower) = lower {
        link.tunnel_lower = Some(lower);
    }
    if tunnel_kind(link.arphrd) != Some(kind)
        || link.foreign_parent
        || link.loopback
        || link.flags & (libc::IFF_POINTOPOINT | libc::IFF_BROADCAST) as u32
            != libc::IFF_POINTOPOINT as u32
    {
        return None;
    }
    let carrier = lower.or(parent)?;
    let local = local?;
    let remote = remote?;
    if !fixed
        || carrier == 0
        || carrier == link.index
        || parent.is_some_and(|p| p != carrier)
        || Some(local) != address
        || local == remote
        || !unicast_source(family, local).ok()?
        || !unicast_source(family, remote).ok()?
    {
        return None;
    }
    Some(FixedTunnel {
        carrier,
        local: ip_address(family, local).ok()?,
        remote: ip_address(family, remote).ok()?,
    })
}

impl Link {
    fn is_owned_tun(&self, name: [u8; 16], mtu: u32) -> bool {
        // tun_net_initialize sets POINTOPOINT|NOARP|MULTICAST. An attached,
        // administratively up queue also reports RUNNING|LOWER_UP.
        self.name == Some(name)
            && self.mtu == Some(mtu)
            && self.kind == interface_name(b"tun").ok()
            && self.arphrd == libc::ARPHRD_NONE
            && self.flags == 0x110d1
            && self.master == 0
    }
}

#[derive(Clone)]
struct Address {
    family: u8,
    index: u32,
    unicast_source: bool,
    address: IpAddr,
    peer: Option<IpAddr>,
    prefix_len: u8,
    flags: u32,
    scope: u8,
    label: Option<[u8; 16]>,
    unsupported: bool,
    permanent: bool,
    preferred: bool,
}
#[derive(Clone)]
struct Rule {
    family: u8,
    priority: u32,
    table: u32,
    mark: Option<u32>,
    mask: u32,
    action: u8,
    iif: Option<[u8; 16]>,
    oif: Option<[u8; 16]>,
    flags: u32,
    unsupported: bool,
}
#[derive(Clone)]
struct Route {
    family: u8,
    table: u32,
    output: u32,
    input: u32,
    default: bool,
    kind: u8,
    simple: bool,
    native_multicast: bool,
    ipv4_destination: Option<Ipv4Addr>,
    destination: Option<IpAddr>,
    prefix_len: u8,
    metric: u32,
    protocol: u8,
    scope: u8,
    flags: u32,
    gateway: Option<IpAddr>,
    source: Option<IpAddr>,
    preference: u8,
    unsupported: bool,
    outputs: Vec<u32>,
    nexthop: Option<u32>,
    gateway_unsupported: bool,
}

struct Nexthop {
    id: u32,
    output: u32,
    group: Vec<u32>,
    unsupported: bool,
}

impl Snapshot {
    fn push(&mut self, kind: u16, body: &[u8]) -> io::Result<()> {
        if self.links.len()
            + self.addresses.len()
            + self.rules.len()
            + self.routes.len()
            + self.nexthops.len()
            >= MAX_OBJECTS
        {
            return Err(unsupported("topology snapshot exceeds bounded capacity"));
        }
        match kind {
            104 => {
                if body.len() < 8 {
                    return Err(malformed("short nexthop"));
                }
                let mut next = Nexthop {
                    id: 0,
                    output: 0,
                    group: Vec::new(),
                    unsupported: false,
                };
                let mut blackhole = false;
                let mut seen = 0;
                attributes(&body[8..], |kind, value| {
                    unique_attribute(&mut seen, kind)?;
                    match kind {
                        1 => next.id = exact_u32(value)?,
                        2 => {
                            if value.is_empty() || !value.len().is_multiple_of(8) {
                                return Err(malformed("invalid nexthop group"));
                            }
                            for child in value.as_chunks::<8>().0 {
                                if child[5..] != [0, 0, 0] {
                                    next.unsupported = true;
                                }
                                next.group.push(u32_at(child, 0)?);
                            }
                        }
                        3 if value.len() == 2 && u16::from_ne_bytes([value[0], value[1]]) == 0 => {}
                        4 if value.is_empty() => blackhole = true,
                        5 => next.output = exact_u32(value)?,
                        6 => {
                            ip_address(body[0], value)?;
                        }
                        _ => next.unsupported = true,
                    }
                    Ok(())
                })?;
                next.unsupported |=
                    next.id == 0 || (!blackhole && next.output == 0 && next.group.is_empty());
                self.nexthops.push(next);
            }
            16 => {
                if body.len() < 16 {
                    return Err(malformed("short topology link"));
                }
                let index = u32_at(body, 4)?;
                let flags = u32_at(body, 8)?;
                let arphrd = u16::from_ne_bytes([body[2], body[3]]);
                let mut link = Link {
                    index,
                    loopback: flags & 8 != 0,
                    name: None,
                    mtu: None,
                    tx_queue_len: None,
                    kind: None,
                    flags,
                    master: 0,
                    arphrd,
                    parent: index,
                    foreign_parent: false,
                    mac: [0; 6],
                    rx_queues: 0,
                    tx_queues: 0,
                    vlan: None,
                    bond: None,
                    tun_queues: None,
                    tun_disabled_queues: None,
                    big_tcp: false,
                    has_hardware_address: false,
                    address_len: 0,
                    tunnel_lower: None,
                    tunnel: None,
                };
                let mut parent = None;
                let mut tunnel_address = None;
                let mut seen = 0;
                let mut seen_offload = 0;
                let mut info_data = None;
                let mut invalid_tun_info = false;
                raw_attributes(&body[16..], |raw_kind, value| {
                    let kind = raw_kind & NLA_TYPE_MASK;
                    match kind {
                        1 | 3 | 4 | 5 | 10 | libc::IFLA_TXQLEN | 18 | 31 | 32 => {
                            unique_attribute(&mut seen, kind)?
                        }
                        _ => {}
                    }
                    match kind {
                        1 if arphrd == 1 => {
                            if value.len() != 6 {
                                return Err(malformed("invalid link MAC"));
                            }
                            link.mac.copy_from_slice(value);
                        }
                        1 if matches!(arphrd, libc::ARPHRD_NONE | libc::ARPHRD_PPP) => {
                            link.has_hardware_address = !value.is_empty();
                        }
                        1 if arphrd == ARPHRD_RAWIP => link.address_len = value.len() as u16,
                        1 if tunnel_kind(arphrd).is_some() => tunnel_address = Some(value),
                        31 => link.tx_queues = exact_u32(value)?,
                        32 => link.rx_queues = exact_u32(value)?,
                        3 => link.name = Some(netlink_name(value)?),
                        4 => link.mtu = Some(exact_u32(value)?),
                        5 => parent = Some(exact_u32(value)?),
                        libc::IFLA_TXQLEN => link.tx_queue_len = Some(exact_u32(value)?),
                        libc::IFLA_LINK_NETNSID => {
                            exact_u32(value)?;
                            link.foreign_parent = true;
                        }
                        libc::IFLA_GSO_MAX_SIZE
                        | libc::IFLA_GRO_MAX_SIZE
                        | IFLA_GSO_IPV4_MAX_SIZE
                        | IFLA_GRO_IPV4_MAX_SIZE
                            if matches!(
                                arphrd,
                                libc::ARPHRD_NONE
                                    | libc::ARPHRD_ETHER
                                    | libc::ARPHRD_PPP
                                    | ARPHRD_RAWIP
                            ) || tunnel_kind(arphrd).is_some() =>
                        {
                            unique_attribute(&mut seen_offload, kind - libc::IFLA_GSO_MAX_SIZE)?;
                            link.big_tcp |= exact_u32(value)? > LEGACY_OFFLOAD_MAX_SIZE;
                        }
                        10 => {
                            link.master = exact_u32(value)?;
                        }
                        18 => {
                            invalid_tun_info |= raw_kind & NLA_F_NET_BYTEORDER != 0;
                            let mut seen_info = 0;
                            raw_attributes(value, |raw_kind, value| {
                                let kind = raw_kind & NLA_TYPE_MASK;
                                match kind {
                                    1 => {
                                        unique_attribute(&mut seen_info, kind)?;
                                        invalid_tun_info |= raw_kind != kind;
                                        link.kind = Some(netlink_name(value)?);
                                    }
                                    2 => {
                                        invalid_tun_info |= info_data.replace(value).is_some()
                                            || raw_kind & NLA_F_NET_BYTEORDER != 0;
                                    }
                                    _ => {}
                                }
                                Ok(())
                            })?;
                        }
                        _ => {}
                    }
                    Ok(())
                })?;
                link.parent = parent.unwrap_or(index);
                if invalid_tun_info && link.kind == Some(interface_name(b"tun")?) {
                    return Err(malformed("invalid TUN link info attributes"));
                }
                link.tunnel = fixed_tunnel(
                    &mut link,
                    parent,
                    tunnel_address,
                    info_data,
                    !invalid_tun_info,
                );
                if let Some(data) = info_data {
                    if link.tunnel.is_some()
                        && self.tunnel_identity_target.is_some()
                        && link.name == self.tunnel_identity_target
                    {
                        if data.len() > MAX_TUNNEL_IDENTITY {
                            return Err(unsupported(
                                "Host tunnel identity exceeds bounded capacity",
                            ));
                        }
                        if self.tunnel_identity.is_some() {
                            return Err(malformed("duplicate Host tunnel identity"));
                        }
                        self.tunnel_identity = Some(Arc::from(data));
                    }
                    if link.kind == Some(interface_name(b"vlan")?) {
                        let mut id = None;
                        let mut protocol = 0x8100;
                        let mut supported = true;
                        attributes(data, |kind, value| {
                            match kind {
                                1 if value.len() == 2 => {
                                    id = Some(u16::from_ne_bytes([value[0], value[1]]))
                                }
                                5 if value.len() == 2 => {
                                    protocol = u16::from_be_bytes([value[0], value[1]])
                                }
                                2 if value.len() == 8 => supported &= u32_at(value, 0)? & !1 == 0,
                                3 | 4 => attributes(value, |_, mapping| {
                                    if mapping.len() != 8 {
                                        return Err(malformed("invalid VLAN QoS mapping"));
                                    }
                                    supported &= u32_at(mapping, 4)? == 0;
                                    Ok(())
                                })?,
                                _ => supported = false,
                            }
                            Ok(())
                        })?;
                        link.vlan = id
                            .filter(|id| {
                                supported && *id < 4095 && matches!(protocol, 0x8100 | 0x88a8)
                            })
                            .map(|id| (protocol, id));
                    } else if link.kind == Some(interface_name(b"bond")?) {
                        let mut mode = None;
                        let mut hash = None;
                        attributes(data, |kind, value| {
                            match kind {
                                1 if value.len() == 1 => mode = Some(value[0]),
                                14 if value.len() == 1 => hash = Some(value[0]),
                                _ => {}
                            }
                            Ok(())
                        })?;
                        link.bond = mode.zip(hash);
                    } else if link.kind == Some(interface_name(b"tun")?) {
                        let mut seen = 0;
                        raw_attributes(data, |kind, value| {
                            let count = match kind & NLA_TYPE_MASK {
                                IFLA_TUN_NUM_QUEUES => &mut link.tun_queues,
                                IFLA_TUN_NUM_DISABLED_QUEUES => &mut link.tun_disabled_queues,
                                _ => return Ok(()),
                            };
                            if kind & !NLA_TYPE_MASK != 0 {
                                return Err(malformed("invalid TUN queue count attribute flags"));
                            }
                            unique_attribute(&mut seen, kind)?;
                            *count = Some(exact_u32(value)?);
                            Ok(())
                        })?;
                    }
                }
                self.links.push(link);
            }
            20 => {
                if body.len() < 8 {
                    return Err(malformed("short topology address"));
                }
                let family = body[0];
                if !matches!(family, 2 | 10) {
                    return Ok(());
                }
                let mut address = None;
                let mut local = None;
                let mut flags = u32::from(body[2]);
                let mut label = None;
                let mut unsupported = false;
                let mut permanent = true;
                let mut preferred = true;
                let mut seen = 0;
                attributes(&body[8..], |kind, value| {
                    unique_attribute(&mut seen, kind)?;
                    match kind {
                        1 => address = Some(ip_address(family, value)?),
                        2 => local = Some(ip_address(family, value)?),
                        3 => label = Some(netlink_name(value)?),
                        6 => {
                            if value.len() != 16 {
                                return Err(malformed("invalid topology address cache info"));
                            }
                            permanent =
                                u32_at(value, 0)? == u32::MAX && u32_at(value, 4)? == u32::MAX;
                            preferred = u32_at(value, 0)? != 0 && u32_at(value, 4)? != 0;
                        }
                        8 => flags = exact_u32(value)?,
                        11 if value.len() == 1 && value[0] == 0 => {}
                        _ => unsupported = true,
                    }
                    Ok(())
                })?;
                let ip = local
                    .or(address)
                    .ok_or_else(|| malformed("missing topology source address"))?;
                let unicast_source = match ip {
                    IpAddr::V4(ip) => unicast_source(family, &ip.octets())?,
                    IpAddr::V6(ip) => unicast_source(family, &ip.octets())?,
                };
                self.addresses.push(Address {
                    family,
                    index: u32_at(body, 4)?,
                    unicast_source,
                    address: ip,
                    peer: address.filter(|peer| *peer != ip),
                    prefix_len: body[1],
                    flags,
                    scope: body[3],
                    label,
                    unsupported,
                    permanent,
                    preferred,
                });
            }
            32 => {
                if body.len() < 12 {
                    return Err(malformed("short topology rule"));
                }
                let flags = u32_at(body, 8)?;
                let mut rule = Rule {
                    family: body[0],
                    priority: 0,
                    table: u32::from(body[4]),
                    mark: None,
                    mask: 0,
                    action: body[7],
                    iif: None,
                    oif: None,
                    flags,
                    unsupported: body[1..4] != [0, 0, 0] || body[5..7] != [0, 0],
                };
                let mut seen = 0;
                attributes(&body[12..], |kind, value| {
                    unique_attribute(&mut seen, kind)?;
                    match kind {
                        3 => {
                            rule.iif = Some(netlink_name(value)?);
                        }
                        6 => rule.priority = exact_u32(value)?,
                        10 => rule.mark = Some(exact_u32(value)?),
                        15 => rule.table = exact_u32(value)?,
                        16 => rule.mask = exact_u32(value)?,
                        17 => {
                            rule.oif = Some(netlink_name(value)?);
                            rule.unsupported = true;
                        }
                        14 if exact_u32(value)? == u32::MAX => {}
                        18 if value.is_empty() => {}
                        21 if value.len() == 1 => {}
                        _ => {
                            rule.unsupported = true;
                        }
                    }
                    Ok(())
                })?;
                self.rules.push(rule);
            }
            24 => {
                if body.len() < 12 {
                    return Err(malformed("short topology route"));
                }
                let mut route = Route {
                    family: body[0],
                    table: u32::from(body[4]),
                    output: 0,
                    input: 0,
                    default: body[1] == 0,
                    kind: body[7],
                    simple: body[2] == 0 && body[3] == 0,
                    native_multicast: body[0] == 10 && body[1] == 8 && body[7] == 5,
                    ipv4_destination: None,
                    destination: unspecified(body[0]),
                    prefix_len: body[1],
                    metric: 0,
                    protocol: body[5],
                    scope: body[6],
                    flags: u32_at(body, 8)?,
                    gateway: None,
                    source: None,
                    preference: 0,
                    unsupported: body[2] != 0 || body[3] != 0,
                    outputs: Vec::new(),
                    nexthop: None,
                    gateway_unsupported: false,
                };
                let mut multicast_destination = None;
                let mut seen = 0;
                attributes(&body[12..], |kind, value| {
                    unique_attribute(&mut seen, kind)?;
                    match kind {
                        1 => {
                            multicast_destination = Some(
                                value.len() == 16
                                    && value[0] == 0xff
                                    && value[1..].iter().all(|&byte| byte == 0),
                            );
                            // XDP historically refuses malformed non-/32 destinations at
                            // admission rather than parsing them as usable multicast.
                            route.destination = ip_address(route.family, value).ok();
                            if body[0] == 2 && body[1] == 32 {
                                route.ipv4_destination = Some(Ipv4Addr::from(
                                    <[u8; 4]>::try_from(value)
                                        .map_err(|_| malformed("invalid IPv4 route destination"))?,
                                ));
                            }
                        }
                        3 => {
                            route.input = exact_u32(value)?;
                            route.simple = false;
                            route.unsupported = true;
                            route.gateway_unsupported = true;
                        }
                        4 => route.output = exact_u32(value)?,
                        9 => {
                            let mut rest = value;
                            while !rest.is_empty() {
                                if rest.len() < 8 {
                                    return Err(malformed("short multipath nexthop"));
                                }
                                let len = u16::from_ne_bytes([rest[0], rest[1]]) as usize;
                                if len < 8 || len > rest.len() || ((len + 3) & !3) > rest.len() {
                                    return Err(malformed("invalid multipath nexthop"));
                                }
                                let index = u32_at(rest, 4)?;
                                route.gateway_unsupported |= index == 0;
                                attributes(&rest[8..len], |kind, value| {
                                    if kind != 5 {
                                        route.gateway_unsupported = true;
                                        return Ok(());
                                    }
                                    ip_address(route.family, value)?;
                                    Ok(())
                                })?;
                                route.outputs.push(index);
                                rest = &rest[(len + 3) & !3..];
                            }
                            route.simple = false;
                            route.unsupported = true;
                        }
                        30 => {
                            route.nexthop = Some(exact_u32(value)?);
                            route.simple = false;
                            route.unsupported = true;
                        }
                        5 => route.gateway = Some(ip_address(route.family, value)?),
                        6 => route.metric = exact_u32(value)?,
                        7 => route.source = Some(ip_address(route.family, value)?),
                        12 => {
                            if value.len() != 32 {
                                return Err(malformed("invalid topology route cache info"));
                            }
                            route.unsupported |= u32_at(value, 8)? != 0 || u32_at(value, 12)? != 0;
                        }
                        15 => route.table = exact_u32(value)?,
                        20 if value.len() == 1 && matches!(value[0], 0 | 1 | 3) => {
                            route.preference = value[0];
                        }
                        8 | 23 => route.unsupported = true,
                        _ => {
                            route.simple = false;
                            route.unsupported = true;
                            route.gateway_unsupported = true;
                        }
                    }
                    Ok(())
                })?;
                route.unsupported |= route
                    .destination
                    .is_none_or(|ip| !network_address(ip, route.prefix_len))
                    || (route.prefix_len != 0 && multicast_destination.is_none());
                route.native_multicast &= route.simple && multicast_destination == Some(true);
                route.simple &= route.flags == 0;
                route.native_multicast &= route.simple;
                self.routes.push(route);
            }
            _ => unreachable!(),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn capture_link_body(index: u32, mtu: u32, flags: u32) -> Vec<u8> {
        let mut body = vec![0; 16];
        body[2..4].copy_from_slice(&1u16.to_ne_bytes());
        body[4..8].copy_from_slice(&index.to_ne_bytes());
        body[8..12].copy_from_slice(&flags.to_ne_bytes());
        attribute(&mut body, 1, &[2; 6]);
        attribute(&mut body, 4, &mtu.to_ne_bytes());
        attribute(&mut body, 31, &2u32.to_ne_bytes());
        attribute(&mut body, 32, &2u32.to_ne_bytes());
        body
    }

    pub(super) fn dump_message(sequence: u32, kind: u16, flags: u16, body: &[u8]) -> Vec<u8> {
        let mut bytes = capture_notification(kind, body);
        bytes[6..8].copy_from_slice(&flags.to_ne_bytes());
        bytes[8..12].copy_from_slice(&sequence.to_ne_bytes());
        bytes
    }

    #[test]
    fn dump_retry_restarts_full_snapshot_after_interruption() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;

        for interrupt_on_done in [false, true] {
            let budget = MemoryBudget::new(RTNL_BUFFER_BYTES);
            let mut buffer = CaptureBuffer::new(&budget).unwrap();
            let buffer_address = buffer.bytes.as_ptr();
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut previous_peer: Option<UnixStream> = None;
            let mut opened = 0;
            let mut read = 0;
            let snapshot = with_topology_dump_socket(
                Some(42),
                deadline,
                &mut buffer.bytes,
                || {
                    if let Some(mut peer) = previous_peer.take() {
                        assert_eq!(peer.read(&mut [0]).unwrap(), 0, "old dump socket is open");
                    }
                    let (socket, mut peer) = UnixStream::pair()?;
                    peer.set_nonblocking(true)?;
                    opened += 1;
                    peer.write_all(&[opened])?;
                    previous_peer = Some(peer);
                    Ok((socket.into(), 42))
                },
                |dump| {
                    assert_eq!(dump.deadline, deadline);
                    assert_eq!(dump.buffer.as_ptr(), buffer_address);
                    read += 1;
                    let mut marker = [0];
                    UnixStream::from(dump.fd.try_clone_to_owned()?).read_exact(&mut marker)?;
                    assert_eq!(marker, [read]);

                    let index = u32::from(read) + 10;
                    let mut link =
                        dump_message(1, libc::RTM_NEWLINK, 2, &capture_link_body(index, 1500, 1));
                    link.extend(dump_message(1, 3, 2, &[0; 4]));
                    let mut snapshot = Snapshot::default();
                    let mut record = |kind, body: &[u8]| snapshot.push(kind, body);
                    assert!(dump_datagram(&link, 1, libc::RTM_GETLINK, &mut record)?);

                    let mut route = vec![0; 12];
                    route[0] = 2;
                    route[4] = 254;
                    route[7] = 1;
                    attribute(&mut route, 4, &index.to_ne_bytes());
                    let route_flags = if read == 1 && !interrupt_on_done {
                        2 | NLM_F_DUMP_INTR
                    } else {
                        2
                    };
                    let route = dump_message(2, libc::RTM_NEWROUTE, route_flags, &route);
                    assert!(!dump_datagram(&route, 2, libc::RTM_GETROUTE, &mut record)?);
                    let done_flags = if read == 1 && interrupt_on_done {
                        2 | NLM_F_DUMP_INTR
                    } else {
                        2
                    };
                    let done = dump_message(2, 3, done_flags, &[0; 4]);
                    assert!(dump_datagram(&done, 2, libc::RTM_GETROUTE, &mut record)?);
                    Ok(snapshot)
                },
            )
            .unwrap();
            assert_eq!((opened, read), (2, 2));
            assert_eq!(snapshot.links.len(), 1);
            assert_eq!(snapshot.links[0].index, 12);
            assert_eq!(snapshot.routes.len(), 1);
            assert_eq!(snapshot.routes[0].output, 12);
            assert_eq!(budget.used(), RTNL_BUFFER_BYTES);
        }
    }

    #[test]
    fn dump_retry_exhausts_after_eight_socket_attempts() {
        let deadline = Instant::now() + Duration::from_secs(10);
        let done = dump_message(1, 3, 2 | NLM_F_DUMP_INTR, &[0; 4]);
        let mut opened = 0;
        let error = with_topology_dump_socket(
            None,
            deadline,
            &mut [],
            || {
                opened += 1;
                Ok((std::fs::File::open("/dev/null")?.into(), 42))
            },
            |dump| {
                assert_eq!(dump.deadline, deadline);
                dump_datagram(&done, 1, libc::RTM_GETLINK, |_, _| unreachable!())
            },
        )
        .unwrap_err();
        assert_eq!(opened, 8);
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert_eq!(error.to_string(), DUMP_INTERRUPTED);
    }

    #[test]
    fn dump_retry_preserves_terminal_kernel_timeout() {
        let done = dump_message(1, 3, NLM_F_DUMP_INTR, &(-libc::EINTR).to_ne_bytes());
        let kernel_error = dump_message(1, 2, 0, &(-libc::ETIMEDOUT).to_ne_bytes());
        let mut replies = [done, kernel_error].into_iter();
        let error = with_topology_dump_socket(
            None,
            Instant::now() + Duration::from_secs(10),
            &mut [],
            || Ok((std::fs::File::open("/dev/null")?.into(), 42)),
            |_| {
                dump_datagram(
                    &replies.next().unwrap(),
                    1,
                    libc::RTM_GETLINK,
                    |_, _| unreachable!(),
                )
            },
        )
        .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ETIMEDOUT));
        assert!(replies.next().is_none());
    }

    #[test]
    fn dump_retry_only_retries_matched_dump_interruptions() {
        use io::ErrorKind::{Interrupted, InvalidData, Unsupported};

        for (message, kind, errno) in [
            (
                dump_message(2, 3, NLM_F_DUMP_INTR, &[0; 4]),
                Unsupported,
                None,
            ),
            (
                dump_message(1, 3, NLM_F_DUMP_INTR, &[0; 2]),
                InvalidData,
                None,
            ),
            (
                dump_message(1, 3, NLM_F_DUMP_INTR, &(-libc::EINVAL).to_ne_bytes()),
                InvalidData,
                None,
            ),
            (
                dump_message(1, 2, 0, &(-libc::EOPNOTSUPP).to_ne_bytes()),
                Unsupported,
                Some(libc::EOPNOTSUPP),
            ),
            (
                dump_message(1, 2, 0, &(-libc::EINTR).to_ne_bytes()),
                Interrupted,
                Some(libc::EINTR),
            ),
            (
                dump_message(1, libc::RTM_NEWLINK, 2, &[0; 16]),
                Unsupported,
                None,
            ),
        ] {
            let mut opened = 0;
            let error = with_topology_dump_socket(
                None,
                Instant::now() + Duration::from_secs(10),
                &mut [],
                || {
                    opened += 1;
                    Ok((std::fs::File::open("/dev/null")?.into(), 42))
                },
                |_| {
                    dump_datagram(&message, 1, libc::RTM_GETLINK, |_, _| {
                        Err(unsupported("test topology policy refusal"))
                    })
                },
            )
            .unwrap_err();
            assert_eq!(opened, 1);
            assert_eq!(error.kind(), kind);
            assert_eq!(error.raw_os_error(), errno);
        }
    }

    #[test]
    fn dump_retry_fences_namespace() {
        let done = dump_message(1, 3, NLM_F_DUMP_INTR, &[0; 4]);
        for (expected_cookie, first_cookie, expected_counts) in [
            (None, 42, (2, 1)),
            (Some(42), 42, (2, 1)),
            (Some(41), 42, (1, 0)),
        ] {
            let mut opened = 0;
            let mut read = 0;
            let error = with_topology_dump_socket(
                expected_cookie,
                Instant::now() + Duration::from_secs(10),
                &mut [],
                || {
                    opened += 1;
                    let cookie = if opened == 1 { first_cookie } else { 43 };
                    Ok((std::fs::File::open("/dev/null")?.into(), cookie))
                },
                |_| {
                    read += 1;
                    dump_datagram(&done, 1, libc::RTM_GETLINK, |_, _| unreachable!())
                },
            )
            .unwrap_err();
            assert_eq!((opened, read), expected_counts);
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        }
    }

    pub(super) fn capture_notification(kind: u16, body: &[u8]) -> Vec<u8> {
        let length = 16 + body.len();
        let mut bytes = vec![0; 16];
        bytes[..4].copy_from_slice(&(length as u32).to_ne_bytes());
        bytes[4..6].copy_from_slice(&kind.to_ne_bytes());
        bytes.extend_from_slice(body);
        bytes.resize((length + 3) & !3, 0);
        bytes
    }

    pub(super) fn attribute(bytes: &mut Vec<u8>, kind: u16, value: &[u8]) {
        let length = value.len() + 4;
        bytes.extend_from_slice(&(length as u16).to_ne_bytes());
        bytes.extend_from_slice(&kind.to_ne_bytes());
        bytes.extend_from_slice(value);
        bytes.resize((bytes.len() + 3) & !3, 0);
    }

    pub(super) fn address_body(
        family: u8,
        index: u32,
        address: &[u8],
        local: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut body = vec![0; 8];
        body[0] = family;
        body[1] = if family == 2 { 32 } else { 128 };
        body[4..8].copy_from_slice(&index.to_ne_bytes());
        attribute(&mut body, 1, address);
        if let Some(local) = local {
            attribute(&mut body, 2, local);
        }
        body
    }

    pub(super) fn local_route_body(
        family: u8,
        prefix: u8,
        kind: u8,
        destination: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut body = vec![0; 12];
        body[0] = family;
        body[1] = prefix;
        body[4] = 255;
        body[5] = 2;
        body[7] = kind;
        if let Some(destination) = destination {
            attribute(&mut body, 1, destination);
        }
        attribute(&mut body, 4, &2u32.to_ne_bytes());
        attribute(&mut body, 6, &256u32.to_ne_bytes());
        body
    }

    #[test]
    fn native_broadcasts_require_unambiguous_local_route_authority() {
        let address = [192, 0, 2, 255];
        for (table, prefix, kind, expected) in
            [(255, 32, 3, true), (254, 32, 3, false), (255, 32, 2, false)]
        {
            let mut snapshot = topology();
            let mut body = local_route_body(2, prefix, kind, Some(&address));
            body[4] = table;
            body[24..28].copy_from_slice(&3u32.to_ne_bytes());
            snapshot.push(24, &body).unwrap();
            let (broadcasts, count) = snapshot.ipv4_broadcasts().unwrap();
            assert_eq!(count, usize::from(expected));
            if expected {
                assert_eq!(broadcasts[0], Ipv4Addr::from(address));
            }
        }
        for mutation in [0, 1, 2, 4] {
            let mut snapshot = topology();
            let mut body = local_route_body(2, 32, 3, Some(&address));
            body[24..28].copy_from_slice(&3u32.to_ne_bytes());
            match mutation {
                0 => body[1] = 24,
                1 => body[3] = 4,
                2 => attribute(&mut body, 99, &0u32.to_ne_bytes()),
                3 => {
                    body[24..28].copy_from_slice(&2u32.to_ne_bytes());
                }
                _ => {
                    let mut conflict = local_route_body(2, 32, 2, Some(&address));
                    conflict[24..28].copy_from_slice(&3u32.to_ne_bytes());
                    snapshot.push(24, &conflict).unwrap();
                }
            }
            snapshot.push(24, &body).unwrap();
            assert!(snapshot.ipv4_broadcasts().is_err());
        }
        let mut canonical = topology();
        for address in [[192, 0, 9, 255], [192, 0, 2, 255], [192, 0, 9, 255]] {
            let mut body = local_route_body(2, 32, 3, Some(&address));
            body[24..28].copy_from_slice(&3u32.to_ne_bytes());
            canonical.push(24, &body).unwrap();
        }
        let (addresses, count) = canonical.ipv4_broadcasts().unwrap();
        assert_eq!(count, 2);
        assert_eq!(
            &addresses[..count],
            &[Ipv4Addr::new(192, 0, 2, 255), Ipv4Addr::new(192, 0, 9, 255)]
        );
        let mut snapshot = topology();
        for index in 0..=MAX_BROADCASTS {
            let mut body = local_route_body(2, 32, 3, Some(&[192, 0, index as u8, 255]));
            body[24..28].copy_from_slice(&3u32.to_ne_bytes());
            snapshot.push(24, &body).unwrap();
            if index < MAX_BROADCASTS {
                assert_eq!(snapshot.ipv4_broadcasts().unwrap().1, index + 1);
            }
        }
        assert!(snapshot.ipv4_broadcasts().is_err());
    }

    #[test]
    fn address_parser_classifies_actual_sources_and_prefers_local_to_peer() {
        for (text, expected) in [
            ("127.0.0.1", false),
            ("127.8.9.10", false),
            ("0.0.0.0", false),
            ("255.255.255.255", false),
            ("224.0.0.1", false),
            ("192.0.2.1", true),
            ("::1", false),
            ("::", false),
            ("ff02::1", false),
            ("2001:db8::1", true),
            ("fe80::1", true),
        ] {
            let (family, address) = match text.parse::<IpAddr>().unwrap() {
                IpAddr::V4(ip) => (2, ip.octets().to_vec()),
                IpAddr::V6(ip) => (10, ip.octets().to_vec()),
            };
            let mut snapshot = Snapshot::default();
            snapshot
                .push(20, &address_body(family, 1, &address, None))
                .unwrap();
            assert_eq!(snapshot.addresses[0].unicast_source, expected, "{text}");
        }
        for (address, local, expected) in [
            ([192, 0, 2, 1], [127, 0, 0, 1], false),
            ([127, 0, 0, 1], [192, 0, 2, 1], true),
        ] {
            let mut snapshot = Snapshot::default();
            snapshot
                .push(20, &address_body(2, 1, &address, Some(&local)))
                .unwrap();
            assert_eq!(snapshot.addresses[0].unicast_source, expected);
        }
        assert!(
            Snapshot::default()
                .push(20, &address_body(10, 1, &[0; 4], None))
                .is_err()
        );
        let mut missing = vec![0; 8];
        missing[0] = 10;
        assert!(Snapshot::default().push(20, &missing).is_err());
        let mut duplicate = address_body(2, 1, &[192, 0, 2, 1], None);
        attribute(&mut duplicate, 1, &[127, 0, 0, 1]);
        assert!(Snapshot::default().push(20, &duplicate).is_err());
    }

    fn xdp_link(index: u32, plain: bool, loopback: bool) -> Link {
        let mut body = vec![0; 16];
        body[2..4].copy_from_slice(&(if plain { 1u16 } else { 0xfffe }).to_ne_bytes());
        body[4..8].copy_from_slice(&index.to_ne_bytes());
        body[8..12].copy_from_slice(&(if loopback { 9u32 } else { 0x10001 }).to_ne_bytes());
        let mut snapshot = Snapshot::default();
        snapshot.push(16, &body).unwrap();
        snapshot.links.pop().unwrap()
    }

    pub(super) fn xdp_address(family: u8, index: u32) -> Address {
        let ip = if family == 2 {
            vec![192, 0, 2, 1]
        } else {
            "2001:db8::1".parse::<Ipv6Addr>().unwrap().octets().to_vec()
        };
        let mut snapshot = Snapshot::default();
        snapshot
            .push(20, &address_body(family, index, &ip, None))
            .unwrap();
        snapshot.addresses.pop().unwrap()
    }

    pub(super) fn xdp_rule(family: u8, priority: u32, table: u32, mark: Option<u32>) -> Rule {
        let mut body = vec![0; 12];
        body[0] = family;
        body[7] = 1;
        attribute(&mut body, 6, &priority.to_ne_bytes());
        attribute(&mut body, 15, &table.to_ne_bytes());
        if let Some(mark) = mark {
            attribute(&mut body, 10, &mark.to_ne_bytes());
            attribute(&mut body, 16, &u32::MAX.to_ne_bytes());
        }
        let mut snapshot = Snapshot::default();
        snapshot.push(32, &body).unwrap();
        snapshot.rules.pop().unwrap()
    }

    pub(super) fn xdp_route(family: u8, table: u32, output: u32, default: bool, kind: u8) -> Route {
        let mut body = vec![0; 12];
        body[0] = family;
        body[7] = kind;
        if !default {
            body[1] = if family == 2 { 24 } else { 64 };
            let destination = if family == 2 {
                vec![192, 0, 2, 0]
            } else {
                "2001:db8::".parse::<Ipv6Addr>().unwrap().octets().to_vec()
            };
            attribute(&mut body, 1, &destination);
        }
        attribute(&mut body, 15, &table.to_ne_bytes());
        attribute(&mut body, 4, &output.to_ne_bytes());
        let mut snapshot = Snapshot::default();
        snapshot.push(24, &body).unwrap();
        snapshot.routes.pop().unwrap()
    }

    pub(super) fn topology() -> Snapshot {
        Snapshot {
            links: vec![xdp_link(2, true, false), xdp_link(3, true, false)],
            addresses: vec![xdp_address(2, 3)],
            rules: vec![
                xdp_rule(2, 0, 255, None),
                xdp_rule(2, 100, 100, Some(128)),
                xdp_rule(2, 32766, 254, None),
            ],
            routes: vec![
                xdp_route(2, 100, 3, true, 1),
                xdp_route(2, 254, 2, false, 1),
            ],
            ..Snapshot::default()
        }
    }
}
