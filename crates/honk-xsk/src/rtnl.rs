//! Linux RTNL socket, polling, cookie, and zero-allocation slicing primitives.
//!
//! Share transport, framing and bounded watcher turns. Callers retain their
//! own timeout budgets, buffer ownership and authority-loss policies.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::time::{Duration, Instant};

pub const WATCH_TURN_QUOTA: usize = 256;
pub const SYNC_DRAIN_ROUNDS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TopologyDrain<T = bool> {
    Drained(T),
    More(T),
}

impl<T> TopologyDrain<T> {
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> TopologyDrain<U> {
        match self {
            Self::Drained(value) => TopologyDrain::Drained(f(value)),
            Self::More(value) => TopologyDrain::More(f(value)),
        }
    }
}

pub fn retry_eintr<T>(mut op: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        match op() {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => return result,
        }
    }
}

/// True consumes a datagram; false ends the turn at EAGAIN or a terminal change.
/// Only return Interrupted before consuming a datagram: that step will be retried.
pub fn drain_watch<T: Default>(
    mut step: impl FnMut(&mut T) -> io::Result<bool>,
) -> io::Result<TopologyDrain<T>> {
    let mut value = T::default();
    for _ in 0..WATCH_TURN_QUOTA {
        if !retry_eintr(|| step(&mut value))? {
            return Ok(TopologyDrain::Drained(value));
        }
    }
    Ok(TopologyDrain::More(value))
}

/// Admission cannot defer work. Fold every turn, stopping early only for a terminal result.
pub fn drain_sync<T: Default>(
    mut turn: impl FnMut() -> io::Result<TopologyDrain<T>>,
    mut fold: impl FnMut(&mut T, T) -> bool,
) -> io::Result<T> {
    let mut acc = T::default();
    for _ in 0..SYNC_DRAIN_ROUNDS {
        let (value, more) = match turn()? {
            TopologyDrain::Drained(v) => (v, false),
            TopologyDrain::More(v) => (v, true),
        };
        if fold(&mut acc, value) || !more {
            return Ok(acc);
        }
    }
    Err(invalid_data("topology notification drain bound exceeded"))
}

/// Tail-padding policy for netlink message and attribute slice iteration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TailPolicy {
    /// Every item must include 4-byte alignment padding within the buffer, and
    /// no trailing sub-header bytes may remain.
    StrictPadding,
    /// The final item may end at `length == remaining` without trailing
    /// padding, while non-final items must still be 4-byte aligned and trailing
    /// sub-header bytes are rejected.
    AllowUnpaddedTail,
    /// Stop cleanly when fewer than one header's bytes remain (legacy link
    /// attribute/datagram compatibility).
    AllowShortTail,
}

/// Borrowed view of one netlink message inside a datagram buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Message<'a> {
    pub kind: u16,
    pub flags: u16,
    pub seq: u32,
    pub body: &'a [u8],
}

/// Zero-allocation iterator over netlink messages in a datagram slice.
pub struct Messages<'a> {
    bytes: &'a [u8],
    policy: TailPolicy,
}

/// Borrowed view of one netlink attribute (`nlattr`) inside a payload slice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attr<'a> {
    pub raw_kind: u16,
    pub value: &'a [u8],
}

impl Attr<'_> {
    /// Attribute type with `NLA_F_NESTED` / `NLA_F_NET_BYTEORDER` stripped.
    pub fn kind(self) -> u16 {
        self.raw_kind & 0x3fff
    }
}

/// Zero-allocation iterator over netlink attributes in a payload slice.
pub struct Attrs<'a> {
    bytes: &'a [u8],
    policy: TailPolicy,
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Computes the 4-byte aligned advance for an item of `length` bytes inside
/// `remaining` bytes according to `policy`.
pub fn aligned_extent(length: usize, remaining: usize, policy: TailPolicy) -> io::Result<usize> {
    let aligned = length
        .checked_add(3)
        .ok_or_else(|| invalid_data("netlink length overflow"))?
        & !3;
    match policy {
        TailPolicy::StrictPadding => {
            if aligned > remaining {
                return Err(invalid_data("truncated netlink alignment padding"));
            }
            Ok(aligned)
        }
        TailPolicy::AllowUnpaddedTail => {
            if aligned > remaining && length != remaining {
                return Err(invalid_data("truncated netlink alignment padding"));
            }
            Ok(aligned.min(remaining))
        }
        TailPolicy::AllowShortTail => Ok(aligned.min(remaining)),
    }
}

pub fn messages(bytes: &[u8], policy: TailPolicy) -> Messages<'_> {
    Messages { bytes, policy }
}

impl Messages<'_> {
    /// The header alone can signal that a link needs verification, even if its extent is invalid.
    pub fn peek_kind(&self) -> Option<u16> {
        let header = self.bytes.get(..16)?;
        Some(u16::from_ne_bytes([header[4], header[5]]))
    }
}

impl<'a> Iterator for Messages<'a> {
    type Item = io::Result<Message<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.bytes.is_empty() {
            return None;
        }
        let Some(kind) = self.peek_kind() else {
            self.bytes = &[];
            return match self.policy {
                TailPolicy::AllowShortTail => None,
                TailPolicy::StrictPadding | TailPolicy::AllowUnpaddedTail => {
                    Some(Err(invalid_data("truncated netlink message header")))
                }
            };
        };
        let length = u32::from_ne_bytes(self.bytes[..4].try_into().unwrap()) as usize;
        if length < 16 || length > self.bytes.len() {
            self.bytes = &[];
            return Some(Err(invalid_data("invalid netlink message extent")));
        }
        let advance = match aligned_extent(length, self.bytes.len(), self.policy) {
            Ok(advance) => advance,
            Err(error) => {
                self.bytes = &[];
                return Some(Err(error));
            }
        };
        let message = Message {
            kind,
            flags: u16::from_ne_bytes([self.bytes[6], self.bytes[7]]),
            seq: u32::from_ne_bytes(self.bytes[8..12].try_into().unwrap()),
            body: &self.bytes[16..length],
        };
        self.bytes = &self.bytes[advance..];
        Some(Ok(message))
    }
}

pub fn attrs(bytes: &[u8], policy: TailPolicy) -> Attrs<'_> {
    Attrs { bytes, policy }
}

impl<'a> Iterator for Attrs<'a> {
    type Item = io::Result<Attr<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.bytes.is_empty() {
            return None;
        }
        if self.bytes.len() < 4 {
            self.bytes = &[];
            return match self.policy {
                TailPolicy::AllowShortTail => None,
                TailPolicy::StrictPadding | TailPolicy::AllowUnpaddedTail => {
                    Some(Err(invalid_data("truncated netlink attribute header")))
                }
            };
        }
        let length = usize::from(u16::from_ne_bytes([self.bytes[0], self.bytes[1]]));
        if length < 4 || length > self.bytes.len() {
            self.bytes = &[];
            return Some(Err(invalid_data("invalid netlink attribute extent")));
        }
        let advance = match aligned_extent(length, self.bytes.len(), self.policy) {
            Ok(advance) => advance,
            Err(error) => {
                self.bytes = &[];
                return Some(Err(error));
            }
        };
        let attr = Attr {
            raw_kind: u16::from_ne_bytes([self.bytes[2], self.bytes[3]]),
            value: &self.bytes[4..length],
        };
        self.bytes = &self.bytes[advance..];
        Some(Ok(attr))
    }
}

pub fn attributes<'a>(
    bytes: &'a [u8],
    mut visit: impl FnMut(u16, &'a [u8]) -> io::Result<()>,
) -> io::Result<()> {
    for attr in attrs(bytes, TailPolicy::AllowUnpaddedTail) {
        let attr = attr?;
        visit(attr.kind(), attr.value)?;
    }
    Ok(())
}

pub fn raw_attributes<'a>(
    bytes: &'a [u8],
    mut visit: impl FnMut(u16, &'a [u8]) -> io::Result<()>,
) -> io::Result<()> {
    for attr in attrs(bytes, TailPolicy::AllowUnpaddedTail) {
        let attr = attr?;
        visit(attr.raw_kind, attr.value)?;
    }
    Ok(())
}

/// Opens a namespace-bound netlink socket and binds it to `groups` (pid 0).
pub fn open_socket(protocol: libc::c_int, nonblocking: bool, groups: u32) -> io::Result<OwnedFd> {
    let sock_type =
        libc::SOCK_RAW | libc::SOCK_CLOEXEC | if nonblocking { libc::SOCK_NONBLOCK } else { 0 };
    // SAFETY: socket takes scalar arguments and returns a newly owned descriptor.
    let raw = unsafe { libc::socket(libc::AF_NETLINK, sock_type, protocol) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful socket returned this unique descriptor, adopted once.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: all-zero initialization is valid for sockaddr_nl before setting fields.
    let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    address.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    address.nl_groups = groups;
    // SAFETY: `raw` is a live descriptor and `address` is complete for the supplied length.
    if unsafe {
        libc::bind(
            raw,
            (&address as *const libc::sockaddr_nl).cast(),
            size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

/// Opens a `NETLINK_ROUTE` socket bound to `groups` (pid 0).
pub fn open_route_socket(nonblocking: bool, groups: u32) -> io::Result<OwnedFd> {
    open_socket(libc::NETLINK_ROUTE, nonblocking, groups)
}

/// Sets `SO_RCVTIMEO` on `fd`.
pub fn set_recv_timeout(fd: BorrowedFd<'_>, timeout: Duration) -> io::Result<()> {
    let tv = libc::timeval {
        tv_sec: timeout.as_secs() as _,
        tv_usec: timeout.subsec_micros() as _,
    };
    // SAFETY: `fd` is live and `tv` is an initialized `timeval` matching the supplied length.
    if unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&tv as *const libc::timeval).cast(),
            size_of::<libc::timeval>() as libc::socklen_t,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Joins a netlink multicast group via `NETLINK_ADD_MEMBERSHIP`.
pub fn join_group(fd: BorrowedFd<'_>, group: u32) -> io::Result<()> {
    let group: libc::c_uint = group;
    // SAFETY: `fd` is live and `group` points to an initialized `c_uint` for the call.
    if unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_NETLINK,
            libc::NETLINK_ADD_MEMBERSHIP,
            (&group as *const libc::c_uint).cast(),
            size_of::<libc::c_uint>() as libc::socklen_t,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Enables `NETLINK_PKTINFO` ancillary metadata on `fd`.
pub fn enable_pktinfo(fd: BorrowedFd<'_>) -> io::Result<()> {
    let enabled = 1u32;
    // SAFETY: `fd` is live and `enabled` is an initialized `u32` for the call.
    if unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_NETLINK,
            libc::NETLINK_PKTINFO,
            (&enabled as *const u32).cast(),
            size_of::<u32>() as libc::socklen_t,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Reads `SO_NETNS_COOKIE` from `fd`, rejecting short reads and zero cookies.
pub fn netns_cookie(fd: BorrowedFd<'_>) -> io::Result<u64> {
    let mut cookie = 0u64;
    let mut length = size_of::<u64>() as libc::socklen_t;
    // SAFETY: `fd` is live, `cookie` is writable, and `length` names its exact byte extent.
    if unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_NETNS_COOKIE,
            (&mut cookie as *mut u64).cast(),
            &mut length,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    if length as usize != size_of::<u64>() || cookie == 0 {
        return Err(invalid_data("invalid SO_NETNS_COOKIE"));
    }
    Ok(cookie)
}

/// Waits for `events` on `fd` until `deadline`, retrying `EINTR`.
///
/// When `deadline` has already elapsed and `POLLIN` is requested, polls once
/// with timeout `0` so an already-queued kernel ACK (such as a synchronous
/// `RTM_SETLINK` reply) is still observed.
pub fn wait_netlink(
    fd: BorrowedFd<'_>,
    events: libc::c_short,
    deadline: Instant,
) -> io::Result<()> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() && events & libc::POLLIN == 0 {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "route netlink deadline expired",
            ));
        }
        let milliseconds = if remaining.is_zero() {
            0
        } else {
            remaining
                .as_millis()
                .saturating_add(1)
                .min(i32::MAX as u128) as i32
        };
        let mut pollfd = libc::pollfd {
            fd: fd.as_raw_fd(),
            events,
            revents: 0,
        };
        // SAFETY: `pollfd` is a live single-element array for the duration of `poll`.
        let result = unsafe { libc::poll(&mut pollfd, 1, milliseconds) };
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if pollfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            return Err(io::Error::other("route netlink socket poll error"));
        }
        if result > 0 && pollfd.revents & events != 0 {
            return Ok(());
        }
        if result == 0 {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "route netlink deadline expired",
            ));
        }
    }
}

/// Send to the kernel; callers check the exact datagram length.
pub fn send_kernel(fd: BorrowedFd<'_>, request: &[u8], nonblocking: bool) -> io::Result<usize> {
    // SAFETY: all-zero initialization is valid for `sockaddr_nl`.
    let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    retry_eintr(|| {
        // SAFETY: the descriptor, request slice and initialized kernel address live through sendto.
        let sent = unsafe {
            libc::sendto(
                fd.as_raw_fd(),
                request.as_ptr().cast(),
                request.len(),
                if nonblocking { libc::MSG_DONTWAIT } else { 0 },
                std::ptr::from_ref(&kernel).cast(),
                size_of::<libc::sockaddr_nl>() as _,
            )
        };
        usize::try_from(sent).map_err(|_| io::Error::last_os_error())
    })
}

/// Receives one nonblocking netlink datagram with `MSG_TRUNC`, rejecting empty,
/// truncated, or non-kernel (`nl_pid != 0`) datagrams with `InvalidData`.
pub fn recv_kernel_nonblocking(
    fd: BorrowedFd<'_>,
    buffer: &mut [u8],
    invalid_sender: &'static str,
) -> io::Result<usize> {
    match recv_netlink(fd, buffer, libc::MSG_DONTWAIT)? {
        (n, Some(0)) => Ok(n),
        _ => Err(invalid_data(invalid_sender)),
    }
}

/// One whole datagram and its sender port ID, if a source address was supplied.
pub fn recv_netlink(
    fd: BorrowedFd<'_>,
    buffer: &mut [u8],
    flags: libc::c_int,
) -> io::Result<(usize, Option<u32>)> {
    // SAFETY: all-zero initialization is valid for `sockaddr_nl`.
    let mut source: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    let mut length = size_of::<libc::sockaddr_nl>() as libc::socklen_t;
    // SAFETY: `fd` is live and `buffer`/`source` are writable for their supplied extents.
    let n = unsafe {
        libc::recvfrom(
            fd.as_raw_fd(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            flags | libc::MSG_TRUNC,
            (&mut source as *mut libc::sockaddr_nl).cast(),
            &mut length,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    if n == 0
        || n as usize > buffer.len()
        || (length != 0
            && (length as usize != size_of::<libc::sockaddr_nl>()
                || source.nl_family != libc::AF_NETLINK as libc::sa_family_t))
    {
        return Err(invalid_data("invalid netlink datagram extent or family"));
    }
    Ok((n as usize, (length != 0).then_some(source.nl_pid)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsFd as _;

    #[test]
    fn watch_quota_counts_datagrams_not_signals_and_folds_every_turn() {
        use TopologyDrain::{Drained, More};
        let mut signals = 300;
        let mut packets = 0;
        let mut turns = Vec::new();
        let dirty = drain_sync(
            || {
                let turn = drain_watch(|dirty: &mut bool| {
                    if signals != 0 {
                        signals -= 1;
                        return Err(io::ErrorKind::Interrupted.into());
                    }
                    if packets == 300 {
                        return Ok(false);
                    }
                    *dirty |= packets == 0;
                    packets += 1;
                    Ok(true)
                })?;
                turns.push((turn, packets));
                Ok(turn)
            },
            |acc, change| {
                *acc |= change;
                false
            },
        )
        .unwrap();
        assert!(dirty, "lost the first turn's address notification");
        assert_eq!(turns, [(More(true), 256), (Drained(false), 300)]);
        let mut rounds = 0;
        let err = drain_sync(
            || {
                rounds += 1;
                Ok(More(false))
            },
            |_, _| false,
        )
        .unwrap_err();
        assert_eq!((err.kind(), rounds), (io::ErrorKind::InvalidData, 64));
        let lost = drain_watch::<bool>(|_| Err(io::Error::from_raw_os_error(libc::ENOBUFS)));
        assert_eq!(lost.unwrap_err().raw_os_error(), Some(libc::ENOBUFS));
    }

    #[test]
    fn tail_policies_differentiate_padding_and_short_tails() {
        // 5-byte attribute (4 header + 1 value), no trailing alignment padding.
        let unpadded_attr = [5u8, 0, 7, 0, 0xaa];
        assert!(
            attrs(&unpadded_attr, TailPolicy::StrictPadding)
                .next()
                .unwrap()
                .is_err()
        );
        let parsed = attrs(&unpadded_attr, TailPolicy::AllowUnpaddedTail)
            .collect::<io::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].kind(), 7);
        assert_eq!(parsed[0].value, &[0xaa]);
        assert!(std::ptr::eq(parsed[0].value.as_ptr(), &unpadded_attr[4]));

        // Valid 8-byte attribute followed by 2 trailing bytes (< 4).
        let short_tail_attr = [8u8, 0, 3, 0, 1, 2, 3, 4, 0, 0];
        assert!(
            attrs(&short_tail_attr, TailPolicy::AllowUnpaddedTail)
                .collect::<io::Result<Vec<_>>>()
                .is_err()
        );
        let legacy = attrs(&short_tail_attr, TailPolicy::AllowShortTail)
            .collect::<io::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(legacy.len(), 1);
        assert_eq!(legacy[0].value, &[1, 2, 3, 4]);

        // Unpadded 17-byte message (16 header + 1 body).
        let mut unpadded_msg = [0u8; 17];
        unpadded_msg[..4].copy_from_slice(&17u32.to_ne_bytes());
        unpadded_msg[4..6].copy_from_slice(&16u16.to_ne_bytes());
        unpadded_msg[8..12].copy_from_slice(&9u32.to_ne_bytes());
        unpadded_msg[16] = 0x55;
        assert!(
            messages(&unpadded_msg, TailPolicy::StrictPadding)
                .next()
                .unwrap()
                .is_err()
        );
        let parsed_msg = messages(&unpadded_msg, TailPolicy::AllowUnpaddedTail)
            .collect::<io::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(parsed_msg.len(), 1);
        assert_eq!(parsed_msg[0].kind, 16);
        assert_eq!(parsed_msg[0].seq, 9);
        assert_eq!(parsed_msg[0].body, &[0x55]);
    }

    #[test]
    fn route_socket_and_netns_cookie_work_on_linux() {
        let a = open_route_socket(true, 0).unwrap();
        let b = open_route_socket(false, 0).unwrap();
        set_recv_timeout(b.as_fd(), Duration::from_secs(2)).unwrap();
        enable_pktinfo(b.as_fd()).unwrap();
        join_group(a.as_fd(), 1).unwrap();
        let ca = netns_cookie(a.as_fd()).unwrap();
        let cb = netns_cookie(b.as_fd()).unwrap();
        assert_ne!(ca, 0);
        assert_eq!(ca, cb);
    }
}
