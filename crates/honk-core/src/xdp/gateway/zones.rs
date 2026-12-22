use honk_netstack::{MemoryBudget, MemoryReservation};
use honk_xsk::rtnl::{self, TailPolicy::StrictPadding};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::sync::Arc;
use std::time::{Duration, Instant};

const NFT_REG_VERDICT: u32 = 0;
const XT_CT_NOTRACK_FLAGS: usize = 0x03;
const RECEIVE_BUF_BYTES: usize = 1 << 20;
const ZONE_SCAN_RESERVED: usize = 4 << 20;
const NOTIFICATION_RCVBUF_BYTES: usize = 4 << 20;
const MAX_NOTIFICATION_OVERRUNS: usize = 16;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn attrs<'a>(
    bytes: &'a [u8],
    mut visit: impl FnMut(u16, &'a [u8]) -> io::Result<()>,
) -> io::Result<()> {
    rtnl::attrs(bytes, StrictPadding).try_for_each(|item| {
        let attr = item?;
        visit(attr.kind(), attr.value)
    })
}

fn zone(bytes: &[u8]) -> io::Result<()> {
    if bytes.len() != 2 {
        return Err(invalid("invalid conntrack zone"));
    }
    if u16::from_be_bytes([bytes[0], bytes[1]]) != 0 {
        return Err(invalid("nonzero conntrack zone"));
    }
    Ok(())
}

fn tuple_zone(bytes: &[u8]) -> io::Result<()> {
    attrs(bytes, |kind, value| {
        if kind == 3 {
            zone(value)?;
        }
        Ok(())
    })
}

fn conntrack_zones(bytes: &[u8], expectation: bool) -> io::Result<()> {
    attrs(bytes, |kind, value| {
        if expectation {
            match kind {
                1..=3 => tuple_zone(value)?,
                7 => zone(value)?,
                10 => attrs(value, |kind, value| {
                    if kind == 2 {
                        tuple_zone(value)?;
                    }
                    Ok(())
                })?,
                _ => {}
            }
        } else {
            match kind {
                1 | 2 | 14 => tuple_zone(value)?,
                18 => zone(value)?,
                _ => {}
            }
        }
        Ok(())
    })
}

fn native_u16(bytes: &[u8], offset: usize) -> io::Result<usize> {
    let value = bytes
        .get(offset..offset + 2)
        .ok_or_else(|| invalid("truncated xtables entry"))?;
    Ok(u16::from_ne_bytes([value[0], value[1]]) as usize)
}

fn xt_ct_notrack(revision: u32, info: &[u8], legacy: bool) -> io::Result<bool> {
    // Revision 2 reuses xt_ct_target_info_v1. Legacy entries include the aligned kernel
    // pointer slot after the userspace fields, which the nft compat payload can omit.
    let usersize = match revision {
        0 => 32,
        1 | 2 => 64,
        _ => return Err(invalid("unknown xt CT target revision")),
    };
    let minimum = usersize + if legacy { 8 } else { 0 };
    if info.len() < minimum {
        return Err(invalid("truncated xt CT target info"));
    }
    let flags = native_u16(info, 0)?;
    if flags & 16 != 0 || native_u16(info, 2)? != 0 {
        return Err(invalid("nonzero or dynamic xt CT target zone"));
    }
    Ok(flags & XT_CT_NOTRACK_FLAGS != 0)
}

fn legacy_entries(mut bytes: &[u8], ipv6: bool, expected: u32) -> io::Result<bool> {
    // ip6t_ip6 is 136 bytes; nfcache precedes offsets, counters align to eight.
    let (target_field, entry_size) = if ipv6 { (140, 168) } else { (88, 112) };
    let mut count = 0u32;
    let mut notrack_seen = false;
    while !bytes.is_empty() {
        if bytes.len() < entry_size {
            return Err(invalid("truncated xtables entry"));
        }
        let target = native_u16(bytes, target_field)?;
        let next = native_u16(bytes, target_field + 2)?;
        if target < entry_size || next < target + 32 || next > bytes.len() {
            return Err(invalid("invalid xtables entry offsets"));
        }
        let entry = &bytes[target..next];
        let size = native_u16(entry, 0)?;
        if size < 32 || size != entry.len() {
            return Err(invalid("invalid xtables target size"));
        }
        let name = &entry[2..31];
        let end = name
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| invalid("invalid xtables target name"))?;
        match &name[..end] {
            b"CT" => notrack_seen |= xt_ct_notrack(u32::from(entry[31]), &entry[32..], true)?,
            b"NOTRACK" => notrack_seen = true,
            _ => {}
        }
        count = count
            .checked_add(1)
            .ok_or_else(|| invalid("too many xtables entries"))?;
        bytes = &bytes[next..];
    }
    if count != expected {
        return Err(invalid("xtables entry count mismatch"));
    }
    Ok(notrack_seen)
}

fn attr_value(bytes: &[u8], wanted: u16) -> io::Result<Option<&[u8]>> {
    let mut found = None;
    attrs(bytes, |kind, value| {
        if kind == wanted && found.replace(value).is_some() {
            return Err(invalid("duplicate netlink attribute"));
        }
        Ok(())
    })?;
    Ok(found)
}

fn required(bytes: &[u8], kind: u16) -> io::Result<&[u8]> {
    attr_value(bytes, kind)?.ok_or_else(|| invalid("missing netlink attribute"))
}

fn be32(bytes: &[u8]) -> io::Result<u32> {
    let bytes: [u8; 4] = bytes
        .try_into()
        .map_err(|_| invalid("invalid netlink integer"))?;
    Ok(u32::from_be_bytes(bytes))
}

fn register(value: &[u8]) -> io::Result<usize> {
    match be32(value)? {
        1..=4 => Ok(8 + (be32(value)? as usize - 1) * 4),
        8..=23 => Ok(be32(value)? as usize),
        _ => Err(invalid("invalid nft register")),
    }
}

fn nft_string(bytes: &[u8]) -> io::Result<&[u8]> {
    let Some((&0, value)) = bytes.split_last() else {
        return Err(invalid("invalid nft string"));
    };
    if value.contains(&0) {
        return Err(invalid("invalid nft string"));
    }
    Ok(value)
}

fn nft_rule(bytes: &[u8], mut check_set: impl FnMut(&[u8]) -> io::Result<()>) -> io::Result<bool> {
    let expressions = required(bytes, 4)?;
    let mut known_zero = [false; 24];
    let mut sets: [Option<&[u8]>; 24] = [None; 24];
    let mut notrack_seen = false;
    attrs(expressions, |kind, expression| {
        if kind != 1 {
            return Err(invalid("invalid nft expression list"));
        }
        let name = nft_string(required(expression, 1)?)?;
        let data = attr_value(expression, 2)?.unwrap_or(&[]);
        match name {
            b"immediate" => {
                let destination = required(data, 1)?;
                if be32(destination)? == NFT_REG_VERDICT {
                    required(required(data, 2)?, 2)?;
                } else {
                    let reg = register(destination)?;
                    let value = required(required(data, 2)?, 1)?;
                    let width = value.len().div_ceil(4);
                    if width == 0 || reg + width > known_zero.len() {
                        return Err(invalid("invalid nft immediate width"));
                    }
                    for index in 0..width {
                        let end = (index * 4 + 4).min(value.len());
                        known_zero[reg + index] = end - index * 4 >= 2
                            && value[index * 4..end].iter().all(|&byte| byte == 0);
                        sets[reg + index] = None;
                    }
                }
            }
            b"lookup" => {
                if let Some(dreg) = attr_value(data, 3)? {
                    register(required(data, 2)?)?;
                    let set = nft_string(required(data, 1)?)?;
                    if be32(dreg)? == NFT_REG_VERDICT {
                        // A vmap writes only the verdict, not any tracked data register.
                        return Ok(());
                    }
                    let reg = register(dreg)?;
                    known_zero.fill(false);
                    sets.fill(None);
                    sets[reg] = Some(set);
                }
            }
            b"ct" => {
                if be32(required(data, 2)?)? == 17
                    && let Some(sreg) = attr_value(data, 4)?
                {
                    let reg = register(sreg)?;
                    if let Some(set) = sets[reg] {
                        check_set(set)?;
                    } else if !known_zero[reg] {
                        return Err(invalid("nonzero or unproven nft CT zone"));
                    }
                }
                if attr_value(data, 1)?.is_some() {
                    known_zero.fill(false);
                    sets.fill(None);
                }
            }
            b"target" => {
                match nft_string(required(data, 1)?)? {
                    b"CT" => {
                        let revision = be32(required(data, 2)?)?;
                        notrack_seen |= xt_ct_notrack(revision, required(data, 3)?, false)?;
                    }
                    b"NOTRACK" => notrack_seen = true,
                    _ => {}
                }
                known_zero.fill(false);
                sets.fill(None);
            }
            _ => {
                notrack_seen |= name == b"notrack";
                known_zero.fill(false);
                sets.fill(None);
            }
        }
        Ok(())
    })?;
    Ok(notrack_seen)
}

fn nft_set_elements(bytes: &[u8]) -> io::Result<()> {
    attrs(required(bytes, 3)?, |kind, element| {
        if kind != 1 {
            return Err(invalid("invalid nft set element list"));
        }
        if let Some(flags) = attr_value(element, 3)?
            && be32(flags)? & 1 != 0
        {
            return Ok(());
        }
        let data = required(element, 2)?;
        let value = required(data, 1)?;
        if value.is_empty() || value.iter().any(|&byte| byte != 0) {
            return Err(invalid("nonzero or unproven nft set zone"));
        }
        Ok(())
    })
}

fn no_legacy_raw(names: io::Result<impl io::Read>, net_dev_exists: impl FnOnce() -> bool) -> bool {
    match names {
        Ok(mut file) => {
            let mut names = String::new();
            file.read_to_string(&mut names).is_ok() && !names.lines().any(|line| line == "raw")
        }
        Err(error) => error.kind() == io::ErrorKind::NotFound && net_dev_exists(),
    }
}

fn legacy_table(ipv6: bool, budget: ScanBudget<'_>) -> io::Result<bool> {
    // Avoid requesting a legacy module for an absent table in the socket thread's netns.
    let names = if ipv6 {
        "/proc/thread-self/net/ip6_tables_names"
    } else {
        "/proc/thread-self/net/ip_tables_names"
    };
    if no_legacy_raw(std::fs::File::open(names), || {
        std::fs::metadata("/proc/thread-self/net/dev").is_ok()
    }) {
        return Ok(false);
    }
    let family = if ipv6 { libc::AF_INET6 } else { libc::AF_INET };
    let level = if ipv6 {
        libc::IPPROTO_IPV6
    } else {
        libc::IPPROTO_IP
    };
    let socket = socket2::Socket::new(
        family.into(),
        socket2::Type::RAW,
        Some(libc::IPPROTO_RAW.into()),
    );
    legacy_table_with(ipv6, budget, socket, |fd, option, bytes| {
        legacy_get(fd, level, option, bytes)
    })
}

fn legacy_get(fd: &socket2::Socket, level: i32, option: i32, bytes: &mut [u8]) -> io::Result<()> {
    let mut len = bytes.len() as libc::socklen_t;
    // SAFETY: both legacy queries use a writable buffer of exactly the supplied length.
    let result = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            level,
            option,
            bytes.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else if len as usize != bytes.len() {
        Err(invalid("invalid legacy table reply length"))
    } else {
        Ok(())
    }
}

fn legacy_table_with<S>(
    ipv6: bool,
    budget: ScanBudget<'_>,
    socket: io::Result<S>,
    mut get: impl FnMut(&S, i32, &mut [u8]) -> io::Result<()>,
) -> io::Result<bool> {
    let fd = match socket {
        Err(error)
            if ipv6
                && matches!(
                    error.raw_os_error(),
                    Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT)
                ) =>
        {
            return Ok(false);
        }
        other => other?,
    };
    let mut read_pair = || {
        let mut info = [0u8; 84];
        info[..4].copy_from_slice(b"raw\0");
        get(&fd, 64, &mut info)?;
        let count = u32::from_ne_bytes([info[76], info[77], info[78], info[79]]);
        let size = u32::from_ne_bytes([info[80], info[81], info[82], info[83]]) as usize;
        if size > 32 * 1024 * 1024 {
            return Err(invalid("legacy table too large"));
        }
        let _memory = budget.reserve(40 + size)?;
        let mut entries = vec![0u8; 40 + size];
        entries[..4].copy_from_slice(b"raw\0");
        entries[32..36].copy_from_slice(&(size as u32).to_ne_bytes());
        get(&fd, 65, &mut entries)?;
        legacy_entries(&entries[40..], ipv6, count)
    };
    let mut retries = 2;
    loop {
        match read_pair() {
            Err(error)
                if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ENOPROTOOPT)) =>
            {
                return Ok(false);
            }
            Err(error)
                if retries != 0
                    && matches!(error.raw_os_error(), Some(libc::EAGAIN | libc::EINTR)) =>
            {
                retries -= 1
            }
            result => return result,
        }
    }
}

fn configure_notification_rcvbuf(
    mut current: impl FnMut() -> io::Result<usize>,
    read_max: impl FnOnce() -> io::Result<String>,
    set: impl FnOnce(usize) -> io::Result<()>,
) {
    let Ok(before) = current() else {
        return;
    };
    if before >= NOTIFICATION_RCVBUF_BYTES {
        return;
    }
    let Some(limit) = read_max()
        .ok()
        .and_then(|text| text.trim().parse::<usize>().ok())
    else {
        return;
    };
    // Linux clamps the request to rmem_max before doubling it for SO_RCVBUF.
    if 2 * limit.min(NOTIFICATION_RCVBUF_BYTES) <= before {
        return;
    }
    if set(NOTIFICATION_RCVBUF_BYTES).is_ok()
        && let Ok(after) = current()
        && after < before
    {
        // A lowered cap can prevent restoration. Keep the live subscription.
        tracing::warn!(
            before,
            after,
            "nftables notification receive buffer shrank during tuning"
        );
    }
}

fn netfilter_socket(groups: u32, nonblocking: bool) -> io::Result<OwnedFd> {
    let fd = rtnl::open_socket(libc::NETLINK_NETFILTER, nonblocking, groups)?;
    if groups != 0 {
        let sock = socket2::SockRef::from(&fd);
        configure_notification_rcvbuf(
            || sock.recv_buffer_size(),
            || std::fs::read_to_string("/proc/sys/net/core/rmem_max"),
            |size| sock.set_recv_buffer_size(size),
        );
    }
    Ok(fd)
}

fn receive(fd: &OwnedFd, bytes: &mut [u8], flags: i32) -> io::Result<usize> {
    match rtnl::recv_netlink(fd.as_fd(), bytes, flags)? {
        (n, Some(0)) => Ok(n),
        #[cfg(test)]
        (n, None) => Ok(n), // unnamed UnixDatagram pair
        _ => Err(invalid("invalid netfilter sender")),
    }
}

fn receive_notification(fd: &OwnedFd, bytes: &mut [u8]) -> io::Result<Option<usize>> {
    match rtnl::retry_eintr(|| receive(fd, bytes, libc::MSG_DONTWAIT)) {
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
        result => result.map(Some),
    }
}

fn nft_notifications(bytes: &[u8], mut new_rule: impl FnMut(&[u8])) -> io::Result<()> {
    for message in rtnl::messages(bytes, StrictPadding) {
        let message = message?;
        if message.kind >> 8 != 10 || message.body.len() < 4 {
            return Err(invalid("invalid nft notification"));
        }
        let attributes = &message.body[4..];
        attrs(attributes, |_, _| Ok(()))?;
        if message.kind == (10 << 8) | 6 {
            new_rule(attributes);
        }
    }
    Ok(())
}

fn netfilter_status(payload: &[u8], short: &'static str) -> io::Result<()> {
    let bytes = payload.first_chunk().ok_or_else(|| invalid(short))?;
    match i32::from_ne_bytes(*bytes) {
        0 => Ok(()),
        i32::MIN | 1.. => Err(invalid("invalid netfilter error")),
        error => Err(io::Error::from_raw_os_error(-error)),
    }
}

fn reply_timeout() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "netfilter dump deadline")
}

fn receive_reply(
    fd: &OwnedFd,
    bytes: &mut [u8],
    deadline: Instant,
    mut now: impl FnMut() -> Instant,
) -> io::Result<usize> {
    rtnl::retry_eintr(|| {
        let remaining = deadline.saturating_duration_since(now());
        if remaining.is_zero() {
            return Err(reply_timeout());
        }
        // A zero timeval disables the timeout, including sub-microsecond truncation.
        rtnl::set_recv_timeout(fd.as_fd(), remaining.max(Duration::from_micros(1)))?;
        match receive(fd, bytes, 0) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(reply_timeout()),
            result => result,
        }
    })
}

fn put_attr(bytes: &mut Vec<u8>, kind: u16, value: &[u8]) {
    let len = value.len() + 4;
    bytes.extend_from_slice(&(len as u16).to_ne_bytes());
    bytes.extend_from_slice(&kind.to_ne_bytes());
    bytes.extend_from_slice(value);
    bytes.resize((bytes.len() + 3) & !3, 0);
}

#[derive(Clone, Copy)]
struct ScanBudget<'a> {
    reserved: &'a Arc<MemoryBudget>,
    overflow: &'a Arc<MemoryBudget>,
}

impl ScanBudget<'_> {
    fn reserve(self, bytes: usize) -> io::Result<MemoryReservation> {
        self.reserved
            .reserve(bytes)
            .or_else(|| self.overflow.reserve(bytes))
            .ok_or_else(|| io::Error::other("zone scan memory capacity"))
    }
}

#[derive(Default)]
struct NetfilterReplies {
    entries: Vec<(u8, Vec<u8>, MemoryReservation)>,
    _memory: Option<MemoryReservation>,
}

impl NetfilterReplies {
    fn push(&mut self, budget: ScanBudget<'_>, family: u8, bytes: &[u8]) -> io::Result<()> {
        let memory = budget.reserve(bytes.len())?;
        if self.entries.len() == self.entries.capacity() {
            let capacity = self.entries.capacity().max(4) * 2;
            let storage =
                budget.reserve(capacity * size_of::<(u8, Vec<u8>, MemoryReservation)>())?;
            self.entries
                .try_reserve_exact(capacity - self.entries.len())
                .map_err(io::Error::other)?;
            self._memory = Some(storage);
        }
        self.entries.push((family, bytes.to_vec(), memory));
        Ok(())
    }
}

struct Netfilter<'a> {
    fd: OwnedFd,
    sequence: u32,
    budget: ScanBudget<'a>,
    receive_buf: &'a mut [u8],
}

impl<'a> Netfilter<'a> {
    fn open(budget: ScanBudget<'a>, receive_buf: &'a mut [u8]) -> io::Result<Self> {
        Ok(Self {
            fd: netfilter_socket(0, false)?,
            sequence: 0,
            budget,
            receive_buf,
        })
    }

    fn request(
        &mut self,
        kind: u16,
        family: u8,
        dump: bool,
        attributes: &[(u16, &[u8])],
    ) -> io::Result<NetfilterReplies> {
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| invalid("netfilter sequence exhausted"))?;
        let request_len = 20
            + attributes
                .iter()
                .map(|(_, value)| (value.len() + 7) & !3)
                .sum::<usize>();
        let _request_memory = self.budget.reserve(request_len)?;
        let mut request = Vec::with_capacity(request_len);
        request.resize(20, 0);
        request[4..6].copy_from_slice(&kind.to_ne_bytes());
        request[6..8].copy_from_slice(&(1u16 | if dump { 0x300 } else { 0 }).to_ne_bytes());
        request[8..12].copy_from_slice(&self.sequence.to_ne_bytes());
        request[16] = family;
        for &(kind, value) in attributes {
            put_attr(&mut request, kind, value);
        }
        let len = request.len() as u32;
        request[..4].copy_from_slice(&len.to_ne_bytes());
        if rtnl::send_kernel(self.fd.as_fd(), &request, false)? != request.len() {
            return Err(invalid("short netfilter request"));
        }
        self.replies(kind, dump, Instant::now)
    }

    fn replies(
        &mut self,
        kind: u16,
        dump: bool,
        mut now: impl FnMut() -> Instant,
    ) -> io::Result<NetfilterReplies> {
        let mut out = Some(NetfilterReplies::default());
        let mut total = 0usize;
        let mut done = false;
        let deadline = now() + Duration::from_secs(2);
        while !done {
            let n = receive_reply(&self.fd, self.receive_buf, deadline, &mut now)?;
            total = total
                .checked_add(n)
                .filter(|&size| size <= 32 * 1024 * 1024)
                .ok_or_else(|| invalid("netfilter dump too large"))?;
            for message in rtnl::messages(&self.receive_buf[..n], StrictPadding) {
                let msg = message?;
                if msg.seq != self.sequence || done {
                    return Err(invalid("unexpected netfilter reply"));
                }
                if msg.flags & 0x10 != 0 {
                    if !dump {
                        return Err(invalid("unexpected interrupted netfilter reply"));
                    }
                    // Release the interrupted dump now, but drain through DONE before reuse.
                    out = None;
                }
                done = match msg.kind {
                    2 => {
                        netfilter_status(msg.body, "short netfilter error")?;
                        // Requests never set NLM_F_ACK.
                        return Err(invalid("unexpected netfilter ack"));
                    }
                    3 if !dump => return Err(invalid("unexpected netfilter done")),
                    3 => {
                        if !msg.body.is_empty() {
                            netfilter_status(msg.body, "short netfilter done")?;
                        }
                        true
                    }
                    _ => {
                        if msg.body.len() < 4 || msg.kind >> 8 != kind >> 8 {
                            return Err(invalid("invalid netfilter reply"));
                        }
                        if let Some(replies) = &mut out {
                            replies.push(self.budget, msg.body[0], &msg.body[4..])?;
                        }
                        !dump && msg.flags & 2 == 0
                    }
                };
            }
            // Decode hard kernel errors before rejecting a late completion.
            if now() >= deadline {
                return Err(reply_timeout());
            }
        }
        out.ok_or_else(|| io::Error::new(io::ErrorKind::Interrupted, DumpInterrupted))
    }
}

#[derive(Debug, thiserror::Error)]
#[error("interrupted netfilter dump")]
struct DumpInterrupted;

fn is_dump_interrupted(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.is::<DumpInterrupted>())
}

fn generation_with(
    request: &mut impl FnMut(u16, u8, bool, &[(u16, &[u8])]) -> io::Result<NetfilterReplies>,
) -> io::Result<u32> {
    let replies = request((10 << 8) | 16, 0, false, &[])?;
    if replies.entries.len() != 1 {
        return Err(invalid("invalid nft generation reply"));
    }
    be32(required(&replies.entries[0].1, 1)?)
}

fn nft_inventory(net: &mut Netfilter<'_>) -> io::Result<bool> {
    nft_inventory_with(net.budget, |kind, family, dump, attributes| {
        net.request(kind, family, dump, attributes)
    })
}

enum InventoryScanError {
    DumpInterrupted,
    MissingReferencedSet(io::Error),
    Fatal(io::Error),
}

impl From<io::Error> for InventoryScanError {
    fn from(error: io::Error) -> Self {
        if is_dump_interrupted(&error) {
            Self::DumpInterrupted
        } else {
            Self::Fatal(error)
        }
    }
}

fn nft_inventory_scan(
    budget: ScanBudget<'_>,
    request: &mut impl FnMut(u16, u8, bool, &[(u16, &[u8])]) -> io::Result<NetfilterReplies>,
    notrack_seen: &mut bool,
) -> Result<(), InventoryScanError> {
    for operation in [1u16, 4, 10] {
        let replies = request((10 << 8) | operation, 0, true, &[])?;
        for (_, item, _) in &replies.entries {
            attrs(item, |_, _| Ok(()))?;
        }
    }
    let rules = request((10 << 8) | 7, 0, true, &[])?;
    for (family, rule, _) in &rules.entries {
        let table = required(rule, 1)?;
        nft_string(table)?;
        let mut missing_set = false;
        let result = nft_rule(rule, |set| {
            let _name_memory = budget.reserve(set.len() + 1)?;
            let mut name = Vec::with_capacity(set.len() + 1);
            name.extend_from_slice(set);
            name.push(0);
            let mut query_set = |operation: u16, dump| {
                request(
                    (10 << 8) | operation,
                    *family,
                    dump,
                    &[(1, table), (2, &name)],
                )
                .inspect_err(|error| missing_set = error.raw_os_error() == Some(libc::ENOENT))
            };
            let definitions = query_set(10, false)?;
            if definitions.entries.len() != 1 {
                return Err(invalid("missing referenced nft set"));
            }
            let definition = &definitions.entries[0].1;
            if be32(required(definition, 3)?)? & 0x120 != 0 {
                return Err(invalid("packet-updated nft zone map is not provably zero"));
            }
            if be32(required(definition, 7)?)? != 2 {
                return Err(invalid("nft zone map has unexpected value width"));
            }
            let elements = query_set(13, true)?;
            for (_, elements, _) in &elements.entries {
                nft_set_elements(elements)?;
            }
            Ok(())
        });
        match result {
            Ok(notrack) => *notrack_seen |= notrack,
            Err(error) if missing_set => {
                return Err(InventoryScanError::MissingReferencedSet(error));
            }
            Err(error) => return Err(InventoryScanError::from(error)),
        }
    }
    Ok(())
}

fn nft_inventory_with(
    budget: ScanBudget<'_>,
    mut request: impl FnMut(u16, u8, bool, &[(u16, &[u8])]) -> io::Result<NetfilterReplies>,
) -> io::Result<bool> {
    let mut notrack_seen = false;
    for _ in 0..3 {
        let before = generation_with(&mut request)?;
        let result = match nft_inventory_scan(budget, &mut request, &mut notrack_seen) {
            Ok(()) => Ok(notrack_seen),
            Err(InventoryScanError::DumpInterrupted) => continue,
            Err(InventoryScanError::MissingReferencedSet(error)) => Err(error),
            Err(InventoryScanError::Fatal(error)) => return Err(error),
        };
        if generation_with(&mut request)? == before {
            return result;
        }
    }
    Err(invalid("nft ruleset changed during zone inventory"))
}

pub(crate) struct ZoneAdmission {
    notifications: OwnedFd,
    observe_notrack: bool,
    notrack_seen: bool,
    notification_overrun: bool,
    receive_buf: Vec<u8>,
    _receive_memory: MemoryReservation,
    budget: Arc<MemoryBudget>,
}

impl ZoneAdmission {
    fn subscribe(
        root: &Arc<MemoryBudget>,
        observe_notrack: bool,
        socket: impl FnOnce() -> io::Result<OwnedFd>,
    ) -> io::Result<Self> {
        let capacity = || io::Error::other("zone scan memory capacity");
        let budget = root.child(ZONE_SCAN_RESERVED).ok_or_else(capacity)?;
        let receive_memory = budget.reserve(RECEIVE_BUF_BYTES).ok_or_else(capacity)?;
        Ok(Self {
            notifications: socket()?,
            observe_notrack,
            notrack_seen: false,
            notification_overrun: false,
            receive_buf: vec![0; RECEIVE_BUF_BYTES],
            _receive_memory: receive_memory,
            budget,
        })
    }

    pub(crate) fn reserve_maintenance(
        &self,
        bytes: usize,
        overflow: &Arc<MemoryBudget>,
    ) -> io::Result<MemoryReservation> {
        ScanBudget {
            reserved: &self.budget,
            overflow,
        }
        .reserve(bytes)
    }

    pub(crate) fn read(budget: &Arc<MemoryBudget>, observe_notrack: bool) -> io::Result<Self> {
        let mut admission =
            Self::subscribe(budget, observe_notrack, || netfilter_socket(1 << 6, true))?;
        let scan = ScanBudget {
            reserved: &admission.budget,
            overflow: budget,
        };
        let mut net = Netfilter::open(scan, &mut admission.receive_buf)?;
        for (subsystem, expectation) in [(1u16, false), (2u16, true)] {
            let entries = net.request((subsystem << 8) | 1, 0, true, &[])?;
            for (_, entry, _) in &entries.entries {
                conntrack_zones(entry, expectation)?;
            }
        }
        let notrack_seen =
            legacy_table(false, scan)? | legacy_table(true, scan)? | nft_inventory(&mut net)?;
        if observe_notrack && notrack_seen {
            admission.record_notrack();
        }
        Ok(admission)
    }

    fn record_notrack(&mut self) {
        if !self.notrack_seen {
            self.notrack_seen = true;
            tracing::warn!(
                "Observed notrack; XDP DNS projection remains enabled. Unreachable trailing or loopback-only rules and Host egress are unaffected. If captured LAN or auxiliary L3 LAN traffic actually bypasses conntrack, non-SYN TCP can drop (DropNativePendingConflict) and distinct unconfirmed tuples can accumulate toward the 8192 pending limit until idle expiry. Set datapath.xdp.dns_projection: false on such a gateway."
            );
        }
    }

    fn drain_notifications_with(
        &mut self,
        mut read: impl FnMut(&OwnedFd, &mut [u8]) -> io::Result<Option<usize>>,
    ) -> io::Result<()> {
        let mut total = 0usize;
        let mut overruns = 0usize;
        let result = loop {
            let n = match read(&self.notifications, &mut self.receive_buf) {
                Ok(Some(n)) => n,
                Ok(None) => break Ok(()),
                Err(error) if error.raw_os_error() == Some(libc::ENOBUFS) => {
                    overruns += 1;
                    if overruns >= MAX_NOTIFICATION_OVERRUNS {
                        break Ok(());
                    }
                    continue;
                }
                Err(error) => break Err(error),
            };
            total += n;
            if total > 32 * 1024 * 1024 {
                break Err(invalid("nft notification backlog too large"));
            }
            let mut saw_notrack = false;
            let parsed = nft_notifications(&self.receive_buf[..n], |rule| {
                if self.observe_notrack && !self.notrack_seen {
                    saw_notrack |= matches!(nft_rule(rule, |_| Ok(())), Ok(true));
                }
            });
            // A transient rule can precede a malformed message in the same datagram.
            if saw_notrack {
                self.record_notrack();
            }
            if let Err(error) = parsed {
                break Err(error);
            }
        };
        if overruns > 0 {
            let entered = !std::mem::replace(&mut self.notification_overrun, true);
            if result.is_ok() {
                crate::logging::warn_on_entry!(
                    entered,
                    overruns,
                    saturated = overruns >= MAX_NOTIFICATION_OVERRUNS,
                    "nftables notification socket overflowed (ENOBUFS); continuing with full conntrack-zone inventory scan"
                );
            } else {
                crate::logging::warn_on_entry!(
                    entered,
                    overruns,
                    "nftables notification socket overflowed (ENOBUFS) before notification drain failed"
                );
            }
        } else if result.is_ok() {
            self.notification_overrun = false;
        }
        result
    }

    pub(crate) fn revalidate(&mut self, budget: &Arc<MemoryBudget>) -> io::Result<()> {
        self.revalidate_with(
            budget,
            receive_notification,
            |scan, buf| nft_inventory(&mut Netfilter::open(scan, buf)?),
            legacy_table,
        )
    }

    fn revalidate_with(
        &mut self,
        budget: &Arc<MemoryBudget>,
        read: impl FnMut(&OwnedFd, &mut [u8]) -> io::Result<Option<usize>>,
        nft: impl FnOnce(ScanBudget<'_>, &mut [u8]) -> io::Result<bool>,
        mut legacy: impl FnMut(bool, ScanBudget<'_>) -> io::Result<bool>,
    ) -> io::Result<()> {
        self.drain_notifications_with(read)?;
        let scan = ScanBudget {
            reserved: &self.budget,
            overflow: budget,
        };
        let nft_notrack = nft(scan, &mut self.receive_buf)?;
        let legacy_notrack = legacy(false, scan)? | legacy(true, scan)?;
        if self.observe_notrack && (nft_notrack || legacy_notrack) {
            self.record_notrack();
        }
        Ok(())
    }

    pub(crate) fn notrack_seen(&self) -> bool {
        self.notrack_seen
    }

    pub(in crate::xdp) fn report_notrack(&self, diagnostics: &super::Diagnostics) {
        if self.notrack_seen() {
            diagnostics.set_notrack_observed();
        }
    }
}

impl AsFd for ZoneAdmission {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.notifications.as_fd()
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;

    #[test]
    fn zone_dump_memory_is_charged_until_replies_drop() {
        let storage = 8 * std::mem::size_of::<(u8, Vec<u8>, MemoryReservation)>();
        let budget = MemoryBudget::new(storage + 3);
        let overflow = MemoryBudget::new(0);
        let scan = ScanBudget {
            reserved: &budget,
            overflow: &overflow,
        };
        let mut replies = NetfilterReplies::default();
        replies.push(scan, 2, b"abc").unwrap();
        assert_eq!(budget.used(), storage + 3);
        assert!(replies.push(scan, 2, b"x").is_err());
        drop(replies);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn zone_scan_rejects_missing_receive_budget() {
        let budget = MemoryBudget::new(0);
        assert_eq!(
            ZoneAdmission::read(&budget, true)
                .err()
                .unwrap()
                .to_string(),
            "zone scan memory capacity"
        );
        let root = MemoryBudget::new(ZONE_SCAN_RESERVED);
        let error =
            ZoneAdmission::subscribe(&root, true, || Err(io::ErrorKind::PermissionDenied.into()))
                .err()
                .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(root.used(), 0);
    }

    fn subscription(root: &Arc<MemoryBudget>, observe: bool) -> (UnixDatagram, ZoneAdmission) {
        let (tx, rx) = UnixDatagram::pair().unwrap();
        let zones = ZoneAdmission::subscribe(root, observe, || Ok(rx.into())).unwrap();
        (tx, zones)
    }

    #[test]
    fn scan_borrows_overflow_only_when_its_reserved_share_is_full() {
        let root = MemoryBudget::new(ZONE_SCAN_RESERVED + 4096);
        let (_, zones) = subscription(&root, false);
        let full = zones
            .reserve_maintenance(zones.budget.limit() - RECEIVE_BUF_BYTES, &root)
            .unwrap();
        assert_eq!(root.used(), ZONE_SCAN_RESERVED);
        let extra = zones.reserve_maintenance(4096, &root).unwrap();
        assert_eq!(root.used(), root.limit());
        assert_eq!(
            zones.reserve_maintenance(1, &root).unwrap_err().to_string(),
            "zone scan memory capacity"
        );
        drop((extra, full));
        assert_eq!(zones.budget.used(), RECEIVE_BUF_BYTES);
        drop(zones);
        assert_eq!(root.used(), 0);
    }

    #[test]
    fn netfilter_receive_retries_only_interrupted_calls() {
        use crate::netlink::eintr;
        const TEST: &str =
            "xdp::gateway::zones::tests::netfilter_receive_retries_only_interrupted_calls";
        if crate::test_support::run_exact_in_child("HONK_TEST_NL_EINTR", TEST) {
            return;
        }
        // The same no-restart signal must really interrupt the unwrapped syscall.
        let (tx, rx) = eintr::pair();
        let control = eintr::interrupt(
            || rtnl::recv_netlink(rx.as_fd(), &mut [0; 8], 0),
            || {
                tx.send(b"control").unwrap();
            },
        );
        assert_eq!(control.unwrap_err().kind(), io::ErrorKind::Interrupted);
        let (tx, rx) = eintr::pair();
        let fd = rx.into();
        let mut buffer = [0; 4];
        let start = Instant::now();
        let deadline = start + Duration::from_secs(2);
        let retry = start + Duration::from_secs(1);
        let mut now = start;
        let received = eintr::interrupt(
            || {
                receive_reply(&fd, &mut buffer, deadline, || {
                    std::mem::replace(&mut now, retry)
                })
            },
            || {
                tx.send(b"test").unwrap();
            },
        );
        assert_eq!(received.expect("interrupted netfilter receive"), 4);
        assert_eq!(&buffer, b"test");
        assert_eq!(
            socket2::SockRef::from(&fd).read_timeout().unwrap(),
            Some(deadline - retry)
        );
        assert_eq!(receive_notification(&fd, &mut buffer).unwrap(), None);
        tx.send(b"large").unwrap();
        assert_eq!(
            receive_notification(&fd, &mut buffer).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn full_root_still_scans_and_replaces_local_maps() {
        let root = MemoryBudget::new(ZONE_SCAN_RESERVED + 65536);
        let local = root.reserve(65536).unwrap();
        let (notify, mut zones) = subscription(&root, false);
        let pressure = root.reserve(root.limit() - root.used()).unwrap();
        let buffer = zones.receive_buf.as_ptr();
        let (reply, fd) = UnixDatagram::pair().unwrap();
        let mut fd: OwnedFd = fd.into();
        let kind = (10u16 << 8) | 1;
        let mut message = [0u8; 28];
        message[..4].copy_from_slice(&28u32.to_ne_bytes());
        message[4..6].copy_from_slice(&kind.to_ne_bytes());
        message[20..22].copy_from_slice(&8u16.to_ne_bytes());
        for seq in [1u32, 2] {
            message[8..12].copy_from_slice(&seq.to_ne_bytes());
            notify.send(&message).unwrap();
            zones
                .drain_notifications_with(receive_notification)
                .unwrap();
            assert_eq!(&zones.receive_buf[..message.len()], &message);
            message[24..].copy_from_slice(&seq.to_ne_bytes());
            reply.send(&message).unwrap();
            let mut net = Netfilter {
                fd,
                sequence: seq,
                receive_buf: &mut zones.receive_buf,
                budget: ScanBudget {
                    reserved: &zones.budget,
                    overflow: &root,
                },
            };
            let replies = net.replies(kind, false, Instant::now).unwrap();
            fd = net.fd;
            assert_eq!(replies.entries[0].1, message[20..]);
            assert_eq!(&zones.receive_buf[..message.len()], &message);
            assert_eq!(zones.receive_buf.as_ptr(), buffer);
            drop(replies);
            let overlap = zones.reserve_maintenance(local.bytes(), &root).unwrap();
            assert_eq!(zones.budget.used(), RECEIVE_BUF_BYTES + local.bytes());
            drop(overlap);
            assert_eq!(zones.budget.used(), RECEIVE_BUF_BYTES);
            assert_eq!(root.used(), root.limit());
        }
        drop((zones, local, pressure));
        assert_eq!(root.used(), 0);
    }

    fn attr(kind: u16, payload: &[u8]) -> Vec<u8> {
        let len = payload.len() + 4;
        let mut result = Vec::new();
        result.extend_from_slice(&(len as u16).to_ne_bytes());
        result.extend_from_slice(&kind.to_ne_bytes());
        result.extend_from_slice(payload);
        result.resize((len + 3) & !3, 0);
        result
    }

    #[test]
    fn conntrack_and_expectation_reject_nonzero_zone() {
        assert!(conntrack_zones(&attr(18, &[0, 0]), false).is_ok());
        assert!(conntrack_zones(&attr(18, &[0, 1]), false).is_err());
        assert!(conntrack_zones(&attr(2, &attr(3, &[0, 1])), false).is_err());
        assert!(conntrack_zones(&attr(7, &[0, 1]), true).is_err());
        assert!(conntrack_zones(&attr(1, &attr(3, &[0, 1])), true).is_err());
    }

    fn expression(name: &[u8], data: &[u8]) -> Vec<u8> {
        let mut named = name.to_vec();
        named.push(0);
        let mut expression = attr(1, &named);
        expression.extend(attr(2, data));
        attr(1, &expression)
    }

    fn rule(zone: u8) -> Vec<u8> {
        let mut immediate = attr(1, &1u32.to_be_bytes());
        immediate.extend(attr(2, &attr(1, &[0, zone])));
        let mut ct = attr(2, &17u32.to_be_bytes());
        ct.extend(attr(4, &1u32.to_be_bytes()));
        let mut expressions = expression(b"immediate", &immediate);
        expressions.extend(expression(b"ct", &ct));
        attr(4, &expressions)
    }

    #[test]
    fn nft_zone_constants_and_map_values_are_checked() {
        assert!(!nft_rule(&rule(0), |_| Ok(())).unwrap());
        assert!(nft_rule(&rule(1), |_| Ok(())).is_err());
        let element = |zone| attr(3, &attr(1, &attr(2, &attr(1, &[0, zone]))));
        assert!(nft_set_elements(&element(0)).is_ok());
        assert!(nft_set_elements(&element(1)).is_err());
    }

    #[test]
    fn nft_notrack_is_reported_without_masking_zone_errors() {
        let native = attr(1, &attr(1, b"notrack\0"));
        let xt_ct = |revision: u32, size: usize, flags: u16, zone: u16| {
            let mut data = attr(1, b"CT\0");
            data.extend(attr(2, &revision.to_be_bytes()));
            let mut info = [0; 72];
            info[..2].copy_from_slice(&flags.to_ne_bytes());
            info[2..4].copy_from_slice(&zone.to_ne_bytes());
            data.extend(attr(3, &info[..size]));
            expression(b"target", &data)
        };
        for expr in [
            native.clone(),
            expression(b"notrack", &[]),
            expression(b"target", &attr(1, b"NOTRACK\0")),
            xt_ct(0, 40, 1, 0),
            xt_ct(1, 72, 2, 0),
            xt_ct(2, 72, 3, 0),
            xt_ct(2, 64, 3, 0),
        ] {
            assert!(nft_rule(&attr(4, &expr), |_| Ok(())).unwrap());
        }
        assert!(!nft_rule(&attr(4, &xt_ct(2, 72, 0, 0)), |_| Ok(())).unwrap());
        for (expr, expected) in [
            (xt_ct(2, 72, 3, 7), "nonzero or dynamic xt CT target zone"),
            (
                xt_ct(2, 72, 0x13, 0),
                "nonzero or dynamic xt CT target zone",
            ),
            (xt_ct(3, 72, 3, 0), "unknown xt CT target revision"),
            (xt_ct(2, 63, 3, 0), "truncated xt CT target info"),
        ] {
            assert_eq!(
                nft_rule(&attr(4, &expr), |_| Ok(()))
                    .unwrap_err()
                    .to_string(),
                expected
            );
        }
        let mut expressions = native.clone();
        expressions.extend(required(&rule(7), 4).unwrap());
        assert_eq!(
            nft_rule(&attr(4, &expressions), |_| Ok(()))
                .unwrap_err()
                .to_string(),
            "nonzero or unproven nft CT zone"
        );
        let mut expressions = native;
        expressions.extend(attr(2, &[]));
        assert_eq!(
            nft_rule(&attr(4, &expressions), |_| Ok(()))
                .unwrap_err()
                .to_string(),
            "invalid nft expression list"
        );
    }

    #[test]
    fn nft_short_immediate_is_allowed_unless_used_as_zone() {
        let mut immediate = attr(1, &1u32.to_be_bytes());
        immediate.extend(attr(2, &attr(1, &[0])));
        let mut expressions = expression(b"immediate", &immediate);
        assert!(nft_rule(&attr(4, &expressions), |_| Ok(())).is_ok());
        let mut ct = attr(2, &17u32.to_be_bytes());
        ct.extend(attr(4, &1u32.to_be_bytes()));
        expressions.extend(expression(b"ct", &ct));
        assert!(nft_rule(&attr(4, &expressions), |_| Ok(())).is_err());
    }

    fn lookup(set: &[u8], sreg: u32, dreg: u32) -> Vec<u8> {
        let mut data = attr(1, set);
        data.extend(attr(2, &sreg.to_be_bytes()));
        data.extend(attr(3, &dreg.to_be_bytes()));
        expression(b"lookup", &data)
    }

    #[test]
    fn nft_vmap_preserves_zone_proof_but_cannot_supply_it() {
        for (src, dst) in [(0, 0), (1, 5), (1, 24)] {
            let rule = attr(4, &lookup(b"verdicts\0", src, dst));
            assert!(nft_rule(&rule, |_| Ok(())).is_err());
        }
        let check = |zone: Option<u8>| {
            let mut expressions = Vec::new();
            if let Some(zone) = zone {
                let mut immediate = attr(1, &1u32.to_be_bytes());
                immediate.extend(attr(2, &attr(1, &[0, zone])));
                expressions.extend(expression(b"immediate", &immediate));
            }
            expressions.extend(lookup(b"verdicts\0", 2, 0));
            let mut ct = attr(2, &17u32.to_be_bytes());
            ct.extend(attr(4, &1u32.to_be_bytes()));
            expressions.extend(expression(b"ct", &ct));
            nft_rule(&attr(4, &expressions), |_| {
                panic!("verdict map used as zone")
            })
        };
        assert!(!check(Some(0)).unwrap());
        assert!(check(Some(1)).is_err());
        assert!(check(None).is_err());
    }

    #[test]
    fn nft_zone_map_is_resolved_and_unknown_source_rejected() {
        let mut ct = attr(2, &17u32.to_be_bytes());
        ct.extend(attr(4, &1u32.to_be_bytes()));
        let mut expressions = lookup(b"zones\0", 1, 1);
        expressions.extend(lookup(b"verdicts\0", 2, 0));
        expressions.extend(expression(b"ct", &ct));
        let rule = attr(4, &expressions);
        let mut resolved = false;
        assert!(
            nft_rule(&rule, |name| {
                assert_eq!(name, b"zones");
                resolved = true;
                Ok(())
            })
            .is_ok()
        );
        assert!(resolved);
        assert!(nft_rule(&rule, |_| Err(invalid("nonzero set element"))).is_err());
        assert!(nft_rule(&attr(4, &expression(b"ct", &ct)), |_| Ok(())).is_err());
    }

    #[test]
    fn proc_names_must_prove_the_raw_table_absent() {
        for (bytes, absent) in [
            (b"filter\nmangle\nmyraw\nraw2\n".as_slice(), true),
            (b"", true),
            (b"filter\nraw", false),
            (b"raw\nfilter\n", false),
            (b"filter\n\xff", false),
        ] {
            assert_eq!(no_legacy_raw(Ok(bytes), || unreachable!()), absent);
        }
        for (errno, dev, absent) in [
            (libc::ENOENT, true, true),
            (libc::ENOENT, false, false),
            (libc::EACCES, true, false),
            (libc::EIO, true, false),
        ] {
            assert_eq!(
                no_legacy_raw(Err::<&[u8], _>(io::Error::from_raw_os_error(errno)), || dev),
                absent
            );
        }
    }

    #[test]
    fn legacy_scan_retries_the_complete_pair_and_only_accepts_absent_tables() {
        let root = MemoryBudget::new(40);
        let scan = ScanBudget {
            reserved: &root,
            overflow: &root,
        };
        for ipv6 in [false, true] {
            for errno in [libc::EAFNOSUPPORT, libc::EPROTONOSUPPORT, libc::EPERM] {
                let result = legacy_table_with(
                    ipv6,
                    scan,
                    Err::<(), _>(io::Error::from_raw_os_error(errno)),
                    |_, _, _| unreachable!(),
                );
                if ipv6 && errno != libc::EPERM {
                    assert!(!result.unwrap());
                } else {
                    assert_eq!(result.unwrap_err().raw_os_error(), Some(errno));
                }
            }
        }
        for stage in [64, 65] {
            for errno in [
                libc::ENOENT,
                libc::ENOPROTOOPT,
                libc::EPERM,
                libc::EINTR,
                libc::EAGAIN,
            ] {
                for failures in [2, 3] {
                    let mut attempts = 0;
                    let result = legacy_table_with(false, scan, Ok(()), |_, option, _| {
                        if option == 64 {
                            attempts += 1;
                            assert_eq!(root.used(), 0);
                        } else {
                            assert_eq!(root.used(), 40);
                        }
                        if option == stage && attempts <= failures {
                            Err(io::Error::from_raw_os_error(errno))
                        } else {
                            Ok(())
                        }
                    });
                    let retry = matches!(errno, libc::EINTR | libc::EAGAIN);
                    assert_eq!(attempts, if retry { 3 } else { 1 });
                    if errno == libc::EPERM || (retry && failures == 3) {
                        assert_eq!(result.unwrap_err().raw_os_error(), Some(errno));
                    } else {
                        assert!(!result.unwrap());
                    }
                    assert_eq!(root.used(), 0);
                }
            }
        }
    }

    pub(in crate::xdp::gateway) fn observed_notrack(budget: &Arc<MemoryBudget>) -> ZoneAdmission {
        let (tx, mut zones) = subscription(budget, true);
        let valid = attr(4, &attr(1, &attr(1, b"notrack\0")));
        for (attributes, seen) in [(rule(7), false), (valid.clone(), true), (valid, true)] {
            tx.send(&nft_msg((10 << 8) | 6, 0, 0, &attributes)).unwrap();
            zones
                .drain_notifications_with(receive_notification)
                .unwrap();
            assert_eq!(zones.notrack_seen(), seen);
        }
        zones
    }

    fn with_zone_log(test: &str, check: impl FnOnce(&dyn Fn() -> String)) {
        // Other tracing tests can invalidate the global callsite interest cache.
        let name = format!("xdp::gateway::zones::tests::{test}");
        if crate::test_support::run_exact_in_child("HONK_TEST_ZONE_LOG", &name) {
            return;
        }
        let log = tempfile::NamedTempFile::new().unwrap();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(Arc::new(log.reopen().unwrap()))
            .finish();
        let read = || std::fs::read_to_string(log.path()).unwrap();
        tracing::subscriber::with_default(subscriber, || check(&read));
    }

    #[test]
    fn notrack_notification_warns_once() {
        with_zone_log("notrack_notification_warns_once", |read| {
            observed_notrack(&MemoryBudget::new(ZONE_SCAN_RESERVED));
            let output = read();
            let warnings = output.lines().filter(|line| {
                line.contains("WARN") && line.contains("datapath.xdp.dns_projection: false")
            });
            assert_eq!(warnings.count(), 1, "{output}");
        });
    }

    #[test]
    fn seen_notrack_still_rejects_legacy_zone() {
        let root = MemoryBudget::new(ZONE_SCAN_RESERVED);
        let mut zones = observed_notrack(&root);
        for observe in [false, true] {
            zones.observe_notrack = observe;
            for nft in [false, true] {
                let mut families = Vec::new();
                let error = zones
                    .revalidate_with(
                        &root,
                        receive_notification,
                        |_, _| Ok(nft),
                        |ipv6, _| {
                            families.push(ipv6);
                            if !ipv6 {
                                return Ok(true);
                            }
                            let mut ct = legacy_entry(140, 168, 104, 2, b"CT");
                            ct[202..204].copy_from_slice(&7u16.to_ne_bytes());
                            legacy_entries(&ct, true, 1)
                        },
                    )
                    .unwrap_err();
                assert_eq!(error.to_string(), "nonzero or dynamic xt CT target zone");
                assert_eq!(families, [false, true]);
            }
        }
    }

    fn legacy_entry(
        field: usize,
        size: usize,
        target_size: u16,
        revision: u8,
        name: &[u8],
    ) -> Vec<u8> {
        let next = (size as u16 + target_size).to_ne_bytes();
        let mut entry = vec![0; size + usize::from(target_size)];
        entry[field..field + 2].copy_from_slice(&(size as u16).to_ne_bytes());
        entry[field + 2..field + 4].copy_from_slice(&next);
        entry[size..size + 2].copy_from_slice(&target_size.to_ne_bytes());
        entry[size + 2..size + 2 + name.len()].copy_from_slice(name);
        entry[size + 31] = revision;
        entry
    }

    #[test]
    fn legacy_ct_zone_and_mark_are_rejected() {
        for (ipv6, field, size) in [(false, 88, 112), (true, 140, 168)] {
            let entry = |target_size, revision, name: &[u8]| {
                legacy_entry(field, size, target_size, revision, name)
            };
            let notrack = entry(32, 0, b"NOTRACK");
            assert!(legacy_entries(&notrack, ipv6, 1).unwrap());

            for (revision, target_size) in [(0, 72), (1, 104), (2, 104)] {
                let mut ct = entry(target_size, revision, b"CT");
                assert!(!legacy_entries(&ct, ipv6, 1).unwrap());
                for flags in [1u16, 2, 3] {
                    ct[size + 32..size + 34].copy_from_slice(&flags.to_ne_bytes());
                    assert!(legacy_entries(&ct, ipv6, 1).unwrap());
                }
                ct[size + 34..size + 36].copy_from_slice(&1u16.to_ne_bytes());
                assert_eq!(
                    legacy_entries(&ct, ipv6, 1).unwrap_err().to_string(),
                    "nonzero or dynamic xt CT target zone"
                );
                let mut rules = notrack.clone();
                rules.extend_from_slice(&ct);
                assert!(legacy_entries(&rules, ipv6, 2).is_err());
                ct[size + 34..size + 36].fill(0);
                ct[size + 32..size + 34].copy_from_slice(&0x13u16.to_ne_bytes());
                assert_eq!(
                    legacy_entries(&ct, ipv6, 1).unwrap_err().to_string(),
                    "nonzero or dynamic xt CT target zone"
                );
            }
            assert_eq!(
                legacy_entries(&entry(104, 3, b"CT"), ipv6, 1)
                    .unwrap_err()
                    .to_string(),
                "unknown xt CT target revision"
            );
            assert_eq!(
                legacy_entries(&entry(103, 2, b"CT"), ipv6, 1)
                    .unwrap_err()
                    .to_string(),
                "truncated xt CT target info"
            );
        }
    }

    fn fixture_command(program: &str, arguments: &[&str]) -> io::Result<()> {
        let output = std::process::Command::new(program)
            .args(arguments)
            .output()
            .map_err(|error| {
                io::Error::other(format!(
                    "NOT_EXERCISED: {program} fixture unavailable: {error}"
                ))
            })?;
        if !output.status.success() {
            return Err(io::Error::other(format!(
                "NOT_EXERCISED: {program} {arguments:?}: {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr),
            )));
        }
        Ok(())
    }

    struct ZoneFixture {
        table: String,
        nft: bool,
        legacy_chain: bool,
        legacy_jump: bool,
    }

    impl ZoneFixture {
        fn remove_nft(&mut self) -> io::Result<()> {
            if self.nft {
                fixture_command("nft", &["delete", "table", "inet", &self.table])?;
                self.nft = false;
            }
            Ok(())
        }

        fn cleanup(&mut self) -> io::Result<()> {
            self.remove_nft()?;
            if self.legacy_jump {
                fixture_command(
                    "iptables-legacy",
                    &[
                        "-w",
                        "2",
                        "-t",
                        "raw",
                        "-D",
                        "PREROUTING",
                        "-j",
                        "HONK_ZONE_TEST",
                    ],
                )?;
                self.legacy_jump = false;
            }
            if self.legacy_chain {
                fixture_command(
                    "iptables-legacy",
                    &["-w", "2", "-t", "raw", "-F", "HONK_ZONE_TEST"],
                )?;
                fixture_command(
                    "iptables-legacy",
                    &["-w", "2", "-t", "raw", "-X", "HONK_ZONE_TEST"],
                )?;
                self.legacy_chain = false;
            }
            Ok(())
        }
    }

    impl Drop for ZoneFixture {
        fn drop(&mut self) {
            // The private network namespace also dies with this fixture's thread.
            if let Err(error) = self.cleanup() {
                eprintln!("zone fixture cleanup failed: {error}");
            }
        }
    }

    #[test]
    #[ignore = "requires disposable kernel VM, root, nft and iptables-legacy"]
    fn kernel_gateway_zone_startup_refuses_nft_and_legacy() -> io::Result<()> {
        let expected = std::env::var("HONK_CI_EXPECTED_KERNEL").unwrap_or_default();
        // SAFETY: geteuid has no arguments or memory preconditions.
        let root = unsafe { libc::geteuid() } == 0;
        assert!(
            std::env::var_os("HONK_CI_VM_LANE").is_some()
                && !expected.is_empty()
                && std::fs::read_to_string("/proc/sys/kernel/osrelease")?.trim() == expected
                && root,
            "NOT_EXERCISED: zone fixture requires the disposable kernel VM gate and root",
        );
        std::thread::spawn(|| -> io::Result<()> {
            let original = std::fs::read_link("/proc/thread-self/ns/net")?;
            nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNET).map_err(|error| {
                io::Error::other(format!("NOT_EXERCISED: private netns: {error}"))
            })?;
            assert_ne!(
                original,
                std::fs::read_link("/proc/thread-self/ns/net")?,
                "NOT_EXERCISED: private netns not established"
            );
            fixture_command("nft", &["--version"])?;
            fixture_command("iptables-legacy", &["--version"])?;
            let mut fixture = ZoneFixture {
                table: format!("honk_zone_test_{}", std::process::id()),
                nft: false,
                legacy_chain: false,
                legacy_jump: false,
            };
            let budget = MemoryBudget::new(128 * 1024 * 1024);
            let mut admission = ZoneAdmission::read(&budget, true).map_err(|error| {
                io::Error::other(format!("NOT_EXERCISED: clean zone admission: {error}"))
            })?;
            assert!(!admission.notrack_seen());
            fixture_command("nft", &["add", "table", "inet", &fixture.table])?;
            fixture.nft = true;
            fixture_command(
                "nft",
                &[
                    "add",
                    "chain",
                    "inet",
                    &fixture.table,
                    "raw",
                    "{ type filter hook prerouting priority -300; policy accept; }",
                ],
            )?;
            fixture_command(
                "nft",
                &["add", "rule", "inet", &fixture.table, "raw", "notrack"],
            )?;
            assert!(ZoneAdmission::read(&budget, true)?.notrack_seen());
            assert!(!ZoneAdmission::read(&budget, false)?.notrack_seen());
            fixture_command("nft", &["flush", "chain", "inet", &fixture.table, "raw"])?;
            admission.revalidate(&budget)?;
            assert!(admission.notrack_seen());
            fixture_command(
                "nft",
                &[
                    "add",
                    "rule",
                    "inet",
                    &fixture.table,
                    "raw",
                    "ct",
                    "zone",
                    "set",
                    "7",
                ],
            )?;
            assert!(
                ZoneAdmission::read(&budget, true).is_err(),
                "startup admitted nft zone 7"
            );
            assert!(
                admission.revalidate(&budget).is_err(),
                "runtime admitted nft zone 7"
            );
            fixture.remove_nft()?;
            admission.revalidate(&budget)?;
            let mut admission = ZoneAdmission::read(&budget, true)?;
            assert!(!admission.notrack_seen());
            fixture_command(
                "iptables-legacy",
                &["-w", "2", "-t", "raw", "-N", "HONK_ZONE_TEST"],
            )?;
            fixture.legacy_chain = true;
            fixture_command(
                "iptables-legacy",
                &[
                    "-w",
                    "2",
                    "-t",
                    "raw",
                    "-A",
                    "PREROUTING",
                    "-j",
                    "HONK_ZONE_TEST",
                ],
            )?;
            fixture.legacy_jump = true;
            fixture_command(
                "iptables-legacy",
                &[
                    "-w",
                    "2",
                    "-t",
                    "raw",
                    "-A",
                    "HONK_ZONE_TEST",
                    "-j",
                    "CT",
                    "--zone",
                    "7",
                ],
            )?;
            assert!(
                ZoneAdmission::read(&budget, true).is_err(),
                "startup admitted legacy zone 7"
            );
            assert!(
                admission.revalidate(&budget).is_err(),
                "runtime admitted legacy zone 7"
            );
            fixture_command(
                "iptables-legacy",
                &["-w", "2", "-t", "raw", "-F", "HONK_ZONE_TEST"],
            )?;
            admission.revalidate(&budget)?;
            assert!(!admission.notrack_seen());
            let mut admission = ZoneAdmission::read(&budget, true)?;
            assert!(!admission.notrack_seen());
            fixture_command(
                "iptables-legacy",
                &[
                    "-w",
                    "2",
                    "-t",
                    "raw",
                    "-A",
                    "HONK_ZONE_TEST",
                    "-j",
                    "CT",
                    "--notrack",
                ],
            )?;
            assert!(ZoneAdmission::read(&budget, true)?.notrack_seen());
            admission.revalidate(&budget)?;
            assert!(admission.notrack_seen());
            fixture.cleanup()?;
            admission.revalidate(&budget)?;
            assert!(admission.notrack_seen());
            let clean = ZoneAdmission::read(&budget, true).map_err(|error| {
                io::Error::other(format!(
                    "zone fixture cleanup left failed admission: {error}"
                ))
            })?;
            assert!(!clean.notrack_seen());
            Ok(())
        })
        .join()
        .map_err(|_| io::Error::other("zone admission fixture thread panicked"))?
    }

    fn nft_msg(kind: u16, flags: u16, seq: u32, attributes: &[u8]) -> Vec<u8> {
        // nfgenmsg precedes the attributes, unlike a Netlink control payload.
        netlink_msg(kind, flags, seq, &[&[0; 4][..], attributes].concat())
    }

    fn netlink_msg(kind: u16, flags: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
        let len = 16 + payload.len();
        let padded = (len + 3) & !3;
        let mut message = vec![0u8; padded];
        message[..4].copy_from_slice(&(len as u32).to_ne_bytes());
        message[4..6].copy_from_slice(&kind.to_ne_bytes());
        message[6..8].copy_from_slice(&flags.to_ne_bytes());
        message[8..12].copy_from_slice(&seq.to_ne_bytes());
        message[16..len].copy_from_slice(payload);
        message
    }

    #[test]
    fn notification_rcvbuf_only_requests_provable_increases() {
        let request = |before, limit: Option<&str>| {
            let mut write = None;
            configure_notification_rcvbuf(
                || Ok(before),
                || {
                    assert!(before < 4 << 20, "unnecessary rmem_max read");
                    limit
                        .map(str::to_owned)
                        .ok_or(io::ErrorKind::PermissionDenied.into())
                },
                |size| {
                    write = Some(size);
                    Ok(())
                },
            );
            write
        };
        for limit in ["16777216\n", "106497"] {
            assert_eq!(request(212992, Some(limit)), Some(4 << 20));
        }
        for before in [4 << 20, 6 << 20, 16 << 20] {
            assert_eq!(request(before, Some("16777216\n")), None);
        }
        for limit in [Some("65536"), Some("106496"), None, Some("invalid")] {
            assert_eq!(request(212992, limit), None, "{limit:?}");
        }
    }

    #[test]
    fn notification_rcvbuf_warns_if_cap_falls_during_tuning() {
        let test = "notification_rcvbuf_warns_if_cap_falls_during_tuning";
        with_zone_log(test, |read| {
            for after in [8 << 20, 212992, 131072] {
                let mut sizes = [212992, after].into_iter();
                configure_notification_rcvbuf(
                    || Ok(sizes.next().unwrap()),
                    || Ok("16777216".into()),
                    |_| Ok(()),
                );
                assert_eq!(sizes.len(), 0);
            }
            let output = read();
            let warnings: Vec<_> = output
                .lines()
                .filter(|line| line.contains("WARN"))
                .collect();
            assert_eq!(warnings.len(), 1, "{output}");
            assert!(
                warnings[0].contains("before=212992") && warnings[0].contains("after=131072"),
                "{output}"
            );
        });
    }

    #[test]
    fn netfilter_request_socket_keeps_kernel_default() {
        let size = |fd: OwnedFd| socket2::SockRef::from(&fd).recv_buffer_size().unwrap();
        let before = size(rtnl::open_socket(libc::NETLINK_NETFILTER, false, 0).unwrap());
        assert_eq!(size(netfilter_socket(0, false).unwrap()), before);
        match netfilter_socket(1 << 6, true) {
            Ok(fd) => {
                let limit = std::fs::read_to_string("/proc/sys/net/core/rmem_max")
                    .ok()
                    .and_then(|text| text.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                let expected = if before < 4 << 20 {
                    before.max(2 * limit.min(4 << 20))
                } else {
                    before
                };
                assert_eq!(size(fd), expected);
            }
            Err(error) if error.raw_os_error() == Some(libc::EPERM) => {}
            Err(error) => panic!("unexpected multicast socket error: {error}"),
        }
    }

    fn notifications<'a>(
        events: impl IntoIterator<Item = Result<Option<&'a [u8]>, i32>>,
    ) -> impl FnMut(&OwnedFd, &mut [u8]) -> io::Result<Option<usize>> {
        let mut events = events.into_iter();
        move |_, buf| {
            let event = events.next().expect("unexpected notification read");
            Ok(event.map_err(io::Error::from_raw_os_error)?.map(|frame| {
                buf[..frame.len()].copy_from_slice(frame);
                frame.len()
            }))
        }
    }

    fn drain(zones: &mut ZoneAdmission, events: &[Result<Option<&[u8]>, i32>]) -> io::Result<()> {
        let mut queue = events.iter().copied();
        let result = zones.drain_notifications_with(notifications(&mut queue));
        assert_eq!(queue.len(), 0);
        result
    }

    #[test]
    fn notification_enobufs_recovers_drains_remaining_and_bounds_floods() {
        let test = "notification_enobufs_recovers_drains_remaining_and_bounds_floods";
        with_zone_log(test, |read| {
            let root = MemoryBudget::new(ZONE_SCAN_RESERVED);
            let (_tx, mut zones) = subscription(&root, true);
            let assert_levels = |expected: &[&str]| {
                let text = read();
                let levels: Vec<_> = text
                    .lines()
                    .filter(|line| {
                        line.contains("continuing with full conntrack-zone inventory scan")
                    })
                    .map(|line| line.split_whitespace().next().unwrap())
                    .collect();
                assert_eq!(levels, expected, "{text}");
            };
            let rule = attr(4, &attr(1, &attr(1, b"notrack\0")));
            let msg = nft_msg((10 << 8) | 6, 0, 0, &rule);
            let loss = Err(libc::ENOBUFS);
            drain(&mut zones, &[loss, Ok(Some(&msg)), Ok(None)]).unwrap();
            assert!(zones.notrack_seen());
            assert_levels(&["WARN"]);
            drain(&mut zones, &[loss, Ok(None)]).unwrap();
            assert_levels(&["WARN", "DEBUG"]);
            drain(&mut zones, &[Ok(None)]).unwrap();
            drain(&mut zones, &[loss; 16]).unwrap();
            assert_levels(&["WARN", "DEBUG", "WARN"]);
            assert!(read().contains("saturated=true"));

            drain(&mut zones, &[Ok(None)]).unwrap();
            for events in [&[loss, Err(libc::EIO)][..], &[Err(libc::EIO)]] {
                let err = zones
                    .revalidate_with(
                        &root,
                        notifications(events.iter().copied()),
                        |_, _| panic!("nft scan after failed drain"),
                        |_, _| panic!("legacy scan after failed drain"),
                    )
                    .unwrap_err();
                assert_eq!(err.raw_os_error(), Some(libc::EIO));
            }
            assert_levels(&["WARN", "DEBUG", "WARN"]);
            let failed = read();
            let warnings = failed.lines().filter(|line| {
                line.contains("WARN") && line.contains("before notification drain failed")
            });
            assert_eq!(warnings.count(), 1, "{failed}");

            let bad_msg = nft_msg((1 << 8) | 1, 0, 0, &[]);
            let err = drain(&mut zones, &[loss, Ok(Some(&bad_msg))]).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            drop(zones);
            let (_tx, mut zones) = subscription(&root, true);
            let malformed = nft_msg((10 << 8) | 6, 0, 0, &[0; 4]);
            let mixed = [msg, malformed].concat();
            let err = drain(&mut zones, &[loss, Ok(Some(&mixed))]).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(zones.notrack_seen());
        });
    }

    #[test]
    fn revalidate_after_enobufs_runs_and_enforces_authoritative_scans() {
        let root = MemoryBudget::new(ZONE_SCAN_RESERVED);
        let (_tx, mut zones) = subscription(&root, false);
        let nft_zone = "nonzero or unproven nft CT zone";
        let legacy_zone = "nonzero or dynamic xt CT target zone";
        for (nft, ipv6, expected) in [
            (Ok(true), Ok(false), Ok(())),
            (Err(nft_zone), Ok(false), Err(nft_zone)),
            (Ok(false), Err(legacy_zone), Err(legacy_zone)),
        ] {
            let mut queue = [Err(libc::ENOBUFS), Ok(None)].into_iter();
            let mut nft_ran = false;
            let mut families = Vec::new();
            let result = zones.revalidate_with(
                &root,
                notifications(&mut queue),
                |_, _| {
                    nft_ran = true;
                    nft.map_err(invalid)
                },
                |v6, _| {
                    assert!(nft.is_ok(), "legacy scan after failed nft inventory");
                    families.push(v6);
                    if v6 { ipv6.map_err(invalid) } else { Ok(false) }
                },
            );
            assert_eq!(queue.len(), 0);
            assert!(zones.notification_overrun);
            assert!(nft_ran);
            if nft.is_ok() {
                assert_eq!(families, [false, true]);
            }
            assert_eq!(
                result.map_err(|e| e.to_string()),
                expected.map_err(str::to_owned)
            );
        }
    }

    fn reply_socket<'a>(
        budget: &'a Arc<MemoryBudget>,
        receive_buf: &'a mut [u8],
    ) -> (UnixDatagram, Netfilter<'a>) {
        let (peer, fd) = UnixDatagram::pair().unwrap();
        let net = Netfilter {
            fd: fd.into(),
            sequence: 1,
            budget: ScanBudget {
                reserved: budget,
                overflow: budget,
            },
            receive_buf,
        };
        (peer, net)
    }

    #[test]
    fn interrupted_netfilter_dump_drains_to_done_and_releases_budget() {
        let budget = MemoryBudget::new(1 << 20);
        let mut buf = [0; 4096];
        let (peer, mut net) = reply_socket(&budget, &mut buf);
        let kind = (10 << 8) | 7;
        for flags in [2, 0x12, 2] {
            peer.send(&nft_msg(kind, flags, 1, &attr(1, b"t\0")))
                .unwrap();
        }
        peer.send(&netlink_msg(3, 2, 1, &0i32.to_ne_bytes()))
            .unwrap();
        let next = (10 << 8) | 16;
        peer.send(&nft_msg(next, 0, 2, &attr(1, &7u32.to_be_bytes())))
            .unwrap();

        let mut charged = Vec::new();
        let err = net
            .replies(kind, true, || {
                charged.push(budget.used() != 0);
                Instant::now()
            })
            .err()
            .unwrap();
        assert!(is_dump_interrupted(&err), "{err}");
        // The first interruption must release the charge before DONE, not on return.
        charged.dedup();
        assert_eq!(charged, [false, true, false]);
        assert_eq!(budget.used(), 0);
        net.sequence = 2;
        let replies = net.replies(next, false, Instant::now).unwrap();
        assert_eq!(replies.entries.len(), 1);
        assert_eq!(
            be32(required(&replies.entries[0].1, 1).unwrap()).unwrap(),
            7
        );
        drop(replies);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn netfilter_control_replies_reject_invalid_errno_and_unsolicited_ack() {
        let budget = MemoryBudget::new(1 << 20);
        let mut buf = [0; 128];
        let (peer, mut net) = reply_socket(&budget, &mut buf);
        let kind = (10 << 8) | 7;
        let mut reject = |frame: Vec<u8>, dump, expected: &str| {
            peer.send(&frame).unwrap();
            let err = net.replies(kind, dump, Instant::now).err().unwrap();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData, "{frame:?}");
            assert_eq!(err.to_string(), expected);
            assert!(!is_dump_interrupted(&err));
        };
        for control in [2, 3] {
            for errno in [1i32, i32::MIN] {
                let msg = netlink_msg(control, 0x12, 1, &errno.to_ne_bytes());
                reject(msg, true, "invalid netfilter error");
            }
        }
        peer.send(&nft_msg(kind, 0x12, 1, &[])).unwrap();
        for (control, body, dump, expected) in [
            (2, &[0u8; 4][..], true, "unexpected netfilter ack"),
            (2, &[], true, "short netfilter error"),
            (3, &[0; 2], true, "short netfilter done"),
            (3, &[0; 4], false, "unexpected netfilter done"),
        ] {
            reject(netlink_msg(control, 0, 1, body), dump, expected);
        }
        let interrupted = nft_msg(kind, 0x10, 1, &[]);
        reject(interrupted, false, "unexpected interrupted netfilter reply");
    }

    #[test]
    fn interrupted_dump_deadline_preserves_hard_errors_but_not_late_done() {
        let budget = MemoryBudget::new(1 << 20);
        let mut buf = [0; 128];
        let (peer, mut net) = reply_socket(&budget, &mut buf);
        let kind = (10 << 8) | 7;
        let start = Instant::now();
        for (control, errno, end_ms) in [
            (3, 0, 2260),
            (3, 0, 2000),
            (3, 0, 1999),
            (2, -libc::EPERM, 2260),
            (3, -libc::EPERM, 2260),
        ] {
            peer.send(&nft_msg(kind, 0x12, 1, &[])).unwrap();
            peer.send(&netlink_msg(control, 2, 1, &errno.to_ne_bytes()))
                .unwrap();
            // Request start, then before/after each datagram, without sleeping.
            let mut ticks = [0, 0, 780, 780, end_ms].into_iter();
            let err = net
                .replies(kind, true, || {
                    start + Duration::from_millis(ticks.next().unwrap())
                })
                .err()
                .unwrap();
            if errno != 0 {
                assert_eq!(err.raw_os_error(), Some(libc::EPERM));
            } else if end_ms < 2000 {
                assert!(is_dump_interrupted(&err));
                continue;
            } else {
                assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            }
            assert!(!is_dump_interrupted(&err));
            let timeout = socket2::SockRef::from(&net.fd)
                .read_timeout()
                .unwrap()
                .unwrap();
            assert!((1220..=1240).contains(&timeout.as_millis()), "{timeout:?}");
        }
        let mut receive = |duration: Duration| {
            receive_reply(&net.fd, net.receive_buf, start + duration, || start)
        };
        let err = receive(Duration::from_millis(1)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        peer.send(b"x").unwrap();
        let err = receive(Duration::ZERO).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(receive(Duration::from_nanos(1)).unwrap(), 1);
        assert!(
            socket2::SockRef::from(&net.fd)
                .read_timeout()
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn nft_inventory_retries_interrupted_dumps_and_stale_set_enoent() {
        let budget = MemoryBudget::new(1 << 20);
        let overflow = MemoryBudget::new(0);
        let scan = ScanBudget {
            reserved: &budget,
            overflow: &overflow,
        };
        let empty = NetfilterReplies::default;
        let reply = |family, items: &[&[u8]]| {
            let mut replies = empty();
            for item in items {
                replies.push(scan, family, item).unwrap();
            }
            replies
        };
        let gen_reply = |generation: u32| reply(0, &[&attr(1, &generation.to_be_bytes())]);
        let ct = [attr(2, &17u32.to_be_bytes()), attr(4, &1u32.to_be_bytes())].concat();
        let exprs = [lookup(b"zones\0", 1, 1), expression(b"ct", &ct)].concat();
        let table = |rule| [attr(1, b"filter\0"), rule].concat();
        let map_rule = table(attr(4, &exprs));
        let bad_rule = table(rule(7));
        let plain = table(rule(0));
        let notrack = table(attr(4, &expression(b"notrack", &[])));
        let set_def = [attr(3, &0u32.to_be_bytes()), attr(7, &2u32.to_be_bytes())].concat();

        let scan_rules = |generations: &[u32], rules: Vec<io::Result<NetfilterReplies>>| {
            let mut gens = generations.iter();
            let mut rules = rules.into_iter();
            let result = nft_inventory_with(scan, |kind, _, _, _| match kind & 0xff {
                16 => Ok(gen_reply(*gens.next().expect("extra generation read"))),
                7 => rules.next().expect("extra rules dump"),
                _ => Ok(empty()),
            });
            assert_eq!(rules.len(), 0);
            assert_eq!(gens.len(), 0);
            result
        };
        let interrupted = || Err(io::Error::new(io::ErrorKind::Interrupted, DumpInterrupted));
        assert!(!scan_rules(&[1, 2, 2], vec![interrupted(), Ok(empty())]).unwrap());
        let bad = Ok(reply(2, &[&bad_rule]));
        let err = scan_rules(&[1], vec![bad]).unwrap_err();
        assert_eq!(err.to_string(), "nonzero or unproven nft CT zone");
        let changes = "nft ruleset changed during zone inventory";
        let all = vec![interrupted(), interrupted(), interrupted()];
        assert_eq!(scan_rules(&[1; 3], all).unwrap_err().to_string(), changes);
        let mixed = vec![interrupted(), Ok(empty()), interrupted()];
        let err = scan_rules(&[1, 1, 2, 2], mixed).unwrap_err();
        assert_eq!(err.to_string(), changes);

        for operation in [1, 4, 10, 7] {
            for errno in [libc::EINTR, libc::ENOENT] {
                let mut generations = 0;
                let err = nft_inventory_with(scan, |kind, _, dump, _| match kind & 0xff {
                    16 => {
                        generations += 1;
                        Ok(gen_reply(generations))
                    }
                    op if op == operation && dump => Err(io::Error::from_raw_os_error(errno)),
                    _ => Ok(empty()),
                })
                .unwrap_err();
                assert_eq!(generations, 1, "op {operation}, errno {errno}");
                assert_eq!(err.raw_os_error(), Some(errno));
            }
        }

        let together = Ok(reply(2, &[&notrack, &plain]));
        assert!(scan_rules(&[0, 0], vec![together]).unwrap());
        let separate = vec![Ok(reply(2, &[&notrack])), Ok(reply(2, &[&plain]))];
        assert!(scan_rules(&[0, 1, 1, 1], separate).unwrap());

        for missing in [(10, false), (13, true)] {
            let scan_missing = |generations: &[u32], next_rule: &[u8]| {
                let mut gens = generations.iter();
                let mut scans = 0;
                let mut misses = 0;
                let result =
                    nft_inventory_with(scan, |kind, _, dump, attrs| match (kind & 0xff, dump) {
                        (16, false) => Ok(gen_reply(*gens.next().expect("extra generation read"))),
                        (7, true) => {
                            scans += 1;
                            let rule = if scans == 1 { &map_rule } else { next_rule };
                            Ok(reply(2, &[rule]))
                        }
                        op if op == missing => {
                            assert_eq!(attrs, [(1, &b"filter\0"[..]), (2, &b"zones\0"[..])]);
                            misses += 1;
                            Err(io::Error::from_raw_os_error(libc::ENOENT))
                        }
                        (10, false) => Ok(reply(2, &[&set_def])),
                        _ => Ok(empty()),
                    });
                assert_eq!(gens.len(), 0);
                (result, scans, misses)
            };
            let (ok, scans, misses) = scan_missing(&[10, 11, 11, 11], &plain);
            assert_eq!((scans, misses), (2, 1));
            assert!(!ok.unwrap());
            let (bad, scans, misses) = scan_missing(&[10, 11, 11], &bad_rule);
            assert_eq!((scans, misses), (2, 1));
            assert_eq!(
                bad.unwrap_err().to_string(),
                "nonzero or unproven nft CT zone"
            );
            let (stable, scans, misses) = scan_missing(&[10, 10], &plain);
            assert_eq!((scans, misses), (1, 1));
            assert_eq!(stable.unwrap_err().raw_os_error(), Some(libc::ENOENT));
            let (churn, scans, misses) = scan_missing(&[1, 2, 2, 3, 3, 4], &map_rule);
            assert_eq!((scans, misses), (3, 3));
            assert_eq!(churn.unwrap_err().to_string(), changes);
        }
    }
}
