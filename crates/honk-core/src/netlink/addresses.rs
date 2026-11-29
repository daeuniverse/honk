//! Namespace-bound local addresses for the XDP Gateway. Join multicast groups before taking the baseline.
use super::*;
use honk_netstack::{MemoryBudget, MemoryReservation};
use std::{
    net::{Ipv4Addr, Ipv6Addr},
    sync::Arc,
    time::{Duration, Instant},
};
const MAX_MESSAGE: usize = 1 << 20;
const MAX_ADDRESSES: usize = 2048;
const MAX_DUMP_MESSAGES: usize = 65536;
const ADDRESS_GROUPS: [u32; 3] = [1, 5, 9];
const RTM_GETADDR: u16 = 22;
#[cfg(test)]
const RTM_GETLINK: u16 = 18;
const NLM_F_CAPPED: u16 = 0x100;
const NLM_F_ACK_TLVS: u16 = 0x200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AddressState {
    Synchronizing,
    Ready,
    Desynchronized,
}
pub(crate) struct AddressObserver {
    socket: NlSock,
    generation: u64,
    state: AddressState,
    addresses: Vec<IpAddr>,
    receive: Vec<u8>,
    _charge: MemoryReservation,
}
impl AddressObserver {
    /// Must be called synchronously in the capture namespace, before handing this owner
    /// to any asynchronous executor. The socket itself retains that namespace binding.
    pub(crate) fn new(budget: &Arc<MemoryBudget>, namespace: u64) -> io::Result<Self> {
        let socket = NlSock::new()?;
        let observed = namespace_cookie(socket.fd.as_raw_fd())?;
        if namespace == 0 || namespace != observed {
            return Err(invalid("address observer namespace identity mismatch"));
        }
        let packet_info = 1u32;
        // SAFETY: setsockopt reads one initialized u32 for this synchronous call.
        let result = unsafe {
            libc::setsockopt(
                socket.fd.as_raw_fd(),
                libc::SOL_NETLINK,
                libc::NETLINK_PKTINFO,
                (&packet_info as *const u32).cast(),
                size_of::<u32>() as libc::socklen_t,
            )
        };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        for group in ADDRESS_GROUPS {
            // SAFETY: setsockopt reads one initialized u32 for this synchronous call.
            let result = unsafe {
                libc::setsockopt(
                    socket.fd.as_raw_fd(),
                    libc::SOL_NETLINK,
                    libc::NETLINK_ADD_MEMBERSHIP,
                    (&group as *const u32).cast(),
                    size_of::<u32>() as libc::socklen_t,
                )
            };
            if result < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        let bytes = MAX_MESSAGE + MAX_ADDRESSES * size_of::<IpAddr>() + size_of::<Self>();
        let charge = budget
            .reserve(bytes)
            .ok_or_else(|| io::Error::other("local address memory budget exhausted"))?;
        Ok(Self {
            socket,
            generation: 1,
            state: AddressState::Synchronizing,
            addresses: Vec::with_capacity(MAX_ADDRESSES),
            receive: vec![0; MAX_MESSAGE],
            _charge: charge,
        })
    }
    pub(crate) fn state(&self) -> AddressState {
        self.state
    }
    fn invalidate(&mut self) -> io::Result<()> {
        self.state = AddressState::Synchronizing;
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or_else(|| invalid("address observer generation exhausted"))?;
        Ok(())
    }

    fn fail<T>(&mut self, error: io::Error) -> io::Result<T> {
        self.state = AddressState::Desynchronized;
        self.generation = self.generation.saturating_add(1);
        Err(error)
    }

    /// A finite receive budget prevents a notification flood from starving closure. Loss,
    /// truncation, malformed messages and unexpected late replies close admission.
    pub(crate) fn poll_changes(&mut self) -> io::Result<bool> {
        if self.state == AddressState::Desynchronized {
            return Err(invalid("address observer desynchronized"));
        }
        match self.drain_changes() {
            Ok(changed) => Ok(changed),
            Err(error) => self.fail(error),
        }
    }

    fn drain_changes(&mut self) -> io::Result<bool> {
        let before = self.generation;
        for _ in 0..64 {
            let (n, group) = match self.receive_datagram(true) {
                Ok(Some(datagram)) => datagram,
                Ok(None) => return Ok(before != self.generation),
                Err(error) => return Err(error),
            };
            self.drain_datagram(n, group)?;
        }
        Err(invalid(
            "address observer notification drain bound exceeded",
        ))
    }

    fn drain_datagram(&mut self, n: usize, group: u32) -> io::Result<()> {
        let mut at = 0;
        while at < n {
            let (length, kind, flags, _) = header(&self.receive[at..n])?;
            if flags & NLM_F_DUMP_INTR != 0 || !multicast_notification(group, kind)? {
                return Err(invalid("unexpected or late address observer reply"));
            }
            self.invalidate()?;
            at += align(length);
        }
        Ok(())
    }
    pub(crate) fn synchronize(&mut self) -> io::Result<()> {
        self.synchronize_with(|this| {
            this.dump()?;
            this.poll_changes()?;
            Ok(())
        })
    }
    fn synchronize_with(
        &mut self,
        mut round: impl FnMut(&mut Self) -> io::Result<()>,
    ) -> io::Result<()> {
        if self.state == AddressState::Desynchronized {
            return Err(invalid("address observer desynchronized; recreate owner"));
        }
        for _ in 0..3 {
            self.poll_changes()?;
            self.state = AddressState::Synchronizing;
            let generation = self.generation;
            self.addresses.clear();
            let result = round(self);
            if let Err(error) = result {
                if error
                    .get_ref()
                    .is_some_and(|inner| inner.is::<DumpInterrupted>())
                {
                    continue;
                }
                return self.fail(error);
            }
            if self.generation == generation {
                self.state = AddressState::Ready;
                return Ok(());
            }
        }
        self.fail(invalid(
            "address observer changed throughout bounded synchronization",
        ))
    }
    pub(crate) fn local_addresses(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.addresses.iter().copied()
    }
    fn receive_datagram(&mut self, nonblocking: bool) -> io::Result<Option<(usize, u32)>> {
        let flags = MsgFlags::MSG_PEEK
            | MsgFlags::MSG_TRUNC
            | if nonblocking {
                MsgFlags::MSG_DONTWAIT
            } else {
                MsgFlags::empty()
            };
        let needed = match recv(self.socket.fd.as_raw_fd(), &mut [0; 1], flags) {
            Ok(n) => n,
            Err(nix::errno::Errno::EAGAIN) if nonblocking => return Ok(None),
            Err(nix::errno::Errno::EAGAIN) => return Err(io::ErrorKind::TimedOut.into()),
            Err(error) => return Err(error.into()),
        };
        if needed == 0 || needed > self.receive.len() {
            return Err(invalid("address observer datagram truncated/oversize"));
        }
        // SAFETY: zero initializes the receive-only address and msghdr; all supplied
        // pointers refer to live, writable buffers for this synchronous recvmsg.
        let mut source: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        let mut control = [0usize; 8];
        let mut vector = libc::iovec {
            iov_base: self.receive.as_mut_ptr().cast(),
            iov_len: self.receive.len(),
        };
        message.msg_name = (&mut source as *mut libc::sockaddr_nl).cast();
        message.msg_namelen = size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        message.msg_iov = &mut vector;
        message.msg_iovlen = 1;
        message.msg_control = control.as_mut_ptr().cast();
        message.msg_controllen = std::mem::size_of_val(&control) as _;
        // SAFETY: the initialized msghdr borrows the buffers above only for this call.
        let received = unsafe {
            libc::recvmsg(
                self.socket.fd.as_raw_fd(),
                &mut message,
                if nonblocking { libc::MSG_DONTWAIT } else { 0 },
            )
        };
        if received < 0 {
            let error = io::Error::last_os_error();
            return Err(
                if !nonblocking && error.kind() == io::ErrorKind::WouldBlock {
                    io::ErrorKind::TimedOut.into()
                } else {
                    error
                },
            );
        }
        Ok(Some((
            received as usize,
            datagram_group(needed, received as usize, &source, &message, &control)?,
        )))
    }
    fn dump(&mut self) -> io::Result<()> {
        self.socket.seq = self
            .socket
            .seq
            .checked_add(1)
            .ok_or_else(|| invalid("netlink sequence exhausted"))?;
        let request = encode_request(
            self.socket.seq,
            RTM_GETADDR,
            NLM_F_REQUEST | 0x300,
            &[0; 8],
            &[],
        );
        self.socket.send_datagram(&request)?;
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut exchange = Exchange::new(&request);
        while !exchange.complete {
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let (n, group) = self
                .receive_datagram(false)?
                .ok_or_else(|| invalid("missing netlink datagram"))?;
            self.exchange_datagram(n, group, &mut exchange)?;
        }
        exchange.finish()
    }
    fn exchange_datagram(
        &mut self,
        n: usize,
        group: u32,
        exchange: &mut Exchange<'_>,
    ) -> io::Result<()> {
        let (_, kind, _, sequence) = header(exchange.request)?;
        let mut at = 0;
        while at < n {
            exchange.messages += 1;
            if exchange.messages > MAX_DUMP_MESSAGES {
                return Err(invalid("address observer dump limit exceeded"));
            }
            let (length, response, response_flags, response_sequence) =
                header(&self.receive[at..n])?;
            if multicast_notification(group, response)? {
                self.invalidate()?;
                if response_flags & NLM_F_DUMP_INTR != 0 {
                    return Err(invalid("interrupted address observer notification"));
                }
            } else if response_sequence != sequence || exchange.complete {
                return Err(invalid("late or mismatched address observer reply"));
            } else {
                if response_flags & NLM_F_DUMP_INTR != 0 {
                    exchange.interrupted = true;
                }
                let payload = &self.receive[at + 16..at + length];
                match response {
                    2 | 3 => {
                        let error =
                            completion_error(response, response_flags, payload, exchange.request)?;
                        if error != 0 {
                            exchange.error = Some(io::Error::from_raw_os_error(error));
                        }
                        exchange.complete = true;
                    }
                    RTM_NEWADDR if kind == RTM_GETADDR => {
                        if let Some(ip) = parse_address(payload)? {
                            if self.addresses.len() == MAX_ADDRESSES {
                                return Err(invalid("address dump bound exceeded"));
                            }
                            self.addresses.push(ip);
                        }
                    }
                    _ => return Err(invalid("unexpected address dump reply")),
                }
            }
            at += align(length);
        }
        Ok(())
    }
}
struct Exchange<'a> {
    request: &'a [u8],
    messages: usize,
    complete: bool,
    interrupted: bool,
    error: Option<io::Error>,
}
#[derive(Debug)]
struct DumpInterrupted;

impl std::fmt::Display for DumpInterrupted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("address observer dump interrupted")
    }
}

impl std::error::Error for DumpInterrupted {}
impl<'a> Exchange<'a> {
    fn new(request: &'a [u8]) -> Self {
        Self {
            request,
            messages: 0,
            complete: false,
            interrupted: false,
            error: None,
        }
    }
    fn finish(self) -> io::Result<()> {
        match self.error {
            Some(error) => Err(error),
            None if self.interrupted => {
                Err(io::Error::new(io::ErrorKind::Interrupted, DumpInterrupted))
            }
            None => Ok(()),
        }
    }
}
fn multicast_notification(group: u32, kind: u16) -> io::Result<bool> {
    if group == 0 {
        return Ok(false);
    }
    if !matches!(
        (group, kind),
        (1, RTM_NEWLINK | RTM_DELLINK) | (5 | 9, RTM_NEWADDR | RTM_DELADDR)
    ) {
        return Err(invalid("unexpected local-address multicast message"));
    }
    Ok(true)
}
fn control_align(length: usize) -> Option<usize> {
    let alignment = size_of::<usize>();
    length
        .checked_add(alignment - 1)
        .map(|length| length & !(alignment - 1))
}

fn packet_group(mut bytes: &[u8]) -> io::Result<u32> {
    let header_len = control_align(size_of::<libc::cmsghdr>()).unwrap();
    let mut group = None;
    while !bytes.is_empty() {
        if bytes.len() < header_len {
            return Err(invalid("short address observer control header"));
        }
        // SAFETY: the bounded slice contains a cmsghdr; unaligned reads do not
        // depend on the backing control buffer's alignment.
        let header = unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<libc::cmsghdr>()) };
        #[cfg(target_env = "musl")]
        let length = header.cmsg_len as usize;
        #[cfg(not(target_env = "musl"))]
        let length = header.cmsg_len;
        if length < header_len || length > bytes.len() {
            return Err(invalid("invalid address observer control length"));
        }
        if header.cmsg_level != libc::SOL_NETLINK
            || header.cmsg_type != libc::NETLINK_PKTINFO
            || length != header_len + size_of::<u32>()
            || group.is_some()
        {
            return Err(invalid("invalid or duplicate address observer packet info"));
        }
        group = Some(u32_attr(&bytes[header_len..length])?);
        let padded = control_align(length)
            .ok_or_else(|| invalid("address observer control length overflow"))?;
        if padded > bytes.len() {
            if length != bytes.len() {
                return Err(invalid("truncated address observer control padding"));
            }
            bytes = &[];
        } else {
            bytes = &bytes[padded..];
        }
    }
    group.ok_or_else(|| invalid("missing address observer packet info"))
}

fn datagram_group(
    needed: usize,
    received: usize,
    source: &libc::sockaddr_nl,
    message: &libc::msghdr,
    control: &[usize],
) -> io::Result<u32> {
    if received != needed
        || message.msg_namelen as usize != size_of::<libc::sockaddr_nl>()
        || source.nl_family != libc::AF_NETLINK as libc::sa_family_t
        || source.nl_pid != 0
    {
        return Err(invalid("address observer datagram source/length mismatch"));
    }
    #[cfg(target_env = "musl")]
    let control_len = message.msg_controllen as usize;
    #[cfg(not(target_env = "musl"))]
    let control_len = message.msg_controllen;
    if message.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0
        || control_len > std::mem::size_of_val(control)
    {
        return Err(invalid("address observer datagram/control truncated"));
    }
    // SAFETY: the length is bounded by the initialized stack control buffer.
    let ancillary =
        unsafe { std::slice::from_raw_parts(control.as_ptr().cast::<u8>(), control_len) };
    packet_group(ancillary)
}

fn completion_error(kind: u16, flags: u16, payload: &[u8], request: &[u8]) -> io::Result<i32> {
    if payload.len() < 4 {
        return Err(invalid("short netlink completion"));
    }
    let copied = if kind == 2 {
        let copied = if flags & NLM_F_CAPPED != 0 {
            16
        } else {
            request.len()
        };
        if payload.len() < 4 + copied || payload[4..4 + copied] != request[..copied] {
            return Err(invalid("mismatched netlink error request"));
        }
        copied
    } else if kind == 3 {
        0
    } else {
        return Err(invalid("unexpected netlink completion"));
    };
    if flags & NLM_F_ACK_TLVS != 0 {
        attributes(&payload[4 + copied..], |_, _| Ok(()))?;
    } else if payload.len() != 4 + copied {
        return Err(invalid("unexpected netlink completion data"));
    }
    let error = i32::from_ne_bytes(payload[..4].try_into().unwrap());
    if error > 0 || error == i32::MIN {
        return Err(invalid("invalid netlink errno"));
    }
    if error == 0 && kind != 3 {
        return Err(invalid("unexpected netlink dump ack"));
    }
    Ok(-error)
}
fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn u32_attr(bytes: &[u8]) -> io::Result<u32> {
    Ok(u32::from_ne_bytes(
        bytes
            .try_into()
            .map_err(|_| invalid("invalid u32 attribute"))?,
    ))
}
fn ip_address(family: u8, bytes: &[u8]) -> io::Result<IpAddr> {
    match family as i32 {
        AF_INET => Ok(IpAddr::V4(Ipv4Addr::from(
            <[u8; 4]>::try_from(bytes).map_err(|_| invalid("invalid IPv4 address"))?,
        ))),
        AF_INET6 => Ok(IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(bytes).map_err(|_| invalid("invalid IPv6 address"))?,
        ))),
        _ => Err(invalid("unsupported address family")),
    }
}

fn header(bytes: &[u8]) -> io::Result<(usize, u16, u16, u32)> {
    if bytes.len() < 16 {
        return Err(invalid("short netlink header"));
    }
    let length = u32_attr(&bytes[..4])? as usize;
    if length < 16 || length > bytes.len() || align(length) > bytes.len() {
        return Err(invalid("truncated netlink message"));
    }
    Ok((
        length,
        u16::from_ne_bytes(bytes[4..6].try_into().unwrap()),
        u16::from_ne_bytes(bytes[6..8].try_into().unwrap()),
        u32_attr(&bytes[8..12])?,
    ))
}

fn attributes<'a>(
    mut bytes: &'a [u8],
    mut visit: impl FnMut(u16, &'a [u8]) -> io::Result<()>,
) -> io::Result<()> {
    while !bytes.is_empty() {
        if bytes.len() < 4 {
            return Err(invalid("short route attribute"));
        }
        let length = u16::from_ne_bytes(bytes[..2].try_into().unwrap()) as usize;
        let kind = u16::from_ne_bytes(bytes[2..4].try_into().unwrap()) & 0x3fff;
        if length < 4 || length > bytes.len() || align(length) > bytes.len() {
            return Err(invalid("truncated route attribute"));
        }
        visit(kind, &bytes[4..length])?;
        bytes = &bytes[align(length)..];
    }
    Ok(())
}
fn parse_address(bytes: &[u8]) -> io::Result<Option<IpAddr>> {
    if bytes.len() < 8 {
        return Err(invalid("short address reply"));
    }
    if !matches!(bytes[0] as i32, AF_INET | AF_INET6) {
        return Ok(None);
    }
    let mut ip = None;
    let mut local = None;
    let mut flags = u32::from(bytes[2]);
    let mut valid = true;
    attributes(&bytes[8..], |kind, data| {
        match kind {
            IFA_ADDRESS => ip = Some(ip_address(bytes[0], data)?),
            IFA_LOCAL => local = Some(ip_address(bytes[0], data)?),
            6 => {
                if data.len() != 16 {
                    return Err(invalid("invalid address cache info"));
                }
                valid = u32_attr(&data[4..8])? != 0;
            }
            8 => flags = u32_attr(data)?,
            _ => {}
        }
        Ok(())
    })?;
    if flags & (8 | 64) != 0 || !valid {
        return Ok(None);
    }
    Ok(local.or(ip))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn observer() -> AddressObserver {
        let socket = NlSock::new().unwrap();
        let ns = namespace_cookie(socket.fd.as_raw_fd()).unwrap();
        AddressObserver::new(&MemoryBudget::new(4 << 20), ns).unwrap()
    }
    fn address(last: u8) -> Vec<u8> {
        let mut b = vec![0; 8];
        b[0] = AF_INET6 as u8;
        b[4..8].copy_from_slice(&2u32.to_ne_bytes());
        let mut ip = Ipv6Addr::LOCALHOST.octets();
        ip[15] = last;
        put_attr(&mut b, IFA_LOCAL, &Attr::Bytes(ip.to_vec()));
        b
    }
    fn feed(
        o: &mut AddressObserver,
        bytes: &[u8],
        group: u32,
        e: &mut Exchange<'_>,
    ) -> io::Result<()> {
        o.receive[..bytes.len()].copy_from_slice(bytes);
        o.exchange_datagram(bytes.len(), group, e)
    }
    #[test]
    fn local_set_includes_deprecated_but_not_expired_or_tentative_addresses() {
        let mut b = address(2);
        let mut lifetimes = vec![0; 16];
        lifetimes[4..8].copy_from_slice(&60u32.to_ne_bytes());
        put_attr(&mut b, 6, &Attr::Bytes(lifetimes));
        b[2] = 32;
        assert_eq!(parse_address(&b).unwrap(), Some("::2".parse().unwrap()));
        for flags in [8, 64] {
            b[2] = flags;
            assert_eq!(parse_address(&b).unwrap(), None);
        }
        let mut b = address(2);
        put_attr(&mut b, 6, &Attr::Bytes(vec![0; 16]));
        assert_eq!(parse_address(&b).unwrap(), None);
    }
    #[test]
    fn interrupted_dump_retries_only_after_completion_and_never_publishes_partial_state() {
        for interrupted in 0..=3 {
            let mut o = observer();
            let mut rounds = 0;
            let result = o.synchronize_with(|o| {
                rounds += 1;
                let request = message(RTM_GETADDR, NLM_F_REQUEST | 0x300, rounds, &[0; 8]);
                let mut ex = Exchange::new(&request);
                let row = message(
                    RTM_NEWADDR,
                    if rounds <= interrupted {
                        NLM_F_DUMP_INTR
                    } else {
                        2
                    },
                    rounds,
                    &address(rounds as u8),
                );
                feed(o, &row, 0, &mut ex)?;
                assert!(!ex.complete);
                feed(o, &message(3, 2, rounds, &0i32.to_ne_bytes()), 0, &mut ex)?;
                assert!(ex.complete);
                ex.finish()
            });
            assert_eq!(rounds, (interrupted + 1).min(3));
            assert_eq!(result.is_ok(), interrupted < 3);
            if result.is_ok() {
                assert_eq!(o.state(), AddressState::Ready);
                assert_eq!(
                    o.local_addresses().collect::<Vec<_>>(),
                    [IpAddr::V6(Ipv6Addr::from(u128::from(rounds)))]
                );
            } else {
                assert_eq!(o.state(), AddressState::Desynchronized);
                assert!(o.synchronize().is_err());
            }
        }
    }
    #[test]
    fn multicast_never_completes_an_address_dump() {
        let mut o = observer();
        let seq = 41;
        let request = message(RTM_GETADDR, 0x301, seq, &[0; 8]);
        let mut ex = Exchange::new(&request);
        let row = message(RTM_NEWADDR, 0, seq, &address(5));
        let at = o.generation;
        feed(&mut o, &row, 9, &mut ex).unwrap();
        assert!(!ex.complete && o.addresses.is_empty() && o.generation > at);
        assert!(feed(&mut o, &row, 1, &mut ex).is_err());
        let wrong = message(RTM_NEWADDR, 0, seq + 1, &address(1));
        assert!(feed(&mut o, &wrong, 0, &mut ex).is_err());
        feed(&mut o, &row, 0, &mut ex).unwrap();
        feed(&mut o, &message(3, 2, seq, &0i32.to_ne_bytes()), 0, &mut ex).unwrap();
        assert!(ex.complete);
        assert_eq!(o.addresses, ["::5".parse::<IpAddr>().unwrap()]);
        assert!(feed(&mut o, &row, 0, &mut ex).is_err());
    }
    fn message(kind: u16, flags: u16, sequence: u32, payload: &[u8]) -> Vec<u8> {
        let length = 16 + payload.len();
        let mut bytes = Vec::with_capacity(align(length));
        bytes.extend_from_slice(&(length as u32).to_ne_bytes());
        bytes.extend_from_slice(&kind.to_ne_bytes());
        bytes.extend_from_slice(&flags.to_ne_bytes());
        bytes.extend_from_slice(&sequence.to_ne_bytes());
        bytes.extend_from_slice(&0u32.to_ne_bytes());
        bytes.extend_from_slice(payload);
        bytes.resize(align(length), 0);
        bytes
    }
    fn control_message(group: u32, length: usize, level: i32, kind: i32) -> Vec<u8> {
        let header_len = control_align(size_of::<libc::cmsghdr>()).unwrap();
        let mut bytes = vec![0; control_align(header_len + 4).unwrap()];
        // SAFETY: zero initializes native ABI padding before the header is serialized.
        let mut header: libc::cmsghdr = unsafe { std::mem::zeroed() };
        header.cmsg_len = length as _;
        header.cmsg_level = level;
        header.cmsg_type = kind;
        // SAFETY: the allocated buffer contains an entire native cmsghdr.
        unsafe {
            std::ptr::write_unaligned(bytes.as_mut_ptr().cast::<libc::cmsghdr>(), header);
        }
        bytes[header_len..header_len + 4].copy_from_slice(&group.to_ne_bytes());
        bytes
    }

    fn packet_info(group: u32) -> Vec<u8> {
        control_message(
            group,
            control_align(size_of::<libc::cmsghdr>()).unwrap() + 4,
            libc::SOL_NETLINK,
            libc::NETLINK_PKTINFO,
        )
    }
    #[test]
    fn packet_info_rejects_malformed_and_duplicate_control_messages() {
        let header_len = control_align(size_of::<libc::cmsghdr>()).unwrap();
        for group in [0, 7, 32] {
            let bytes = packet_info(group);
            assert_eq!(packet_group(&bytes).unwrap(), group);
            assert_eq!(packet_group(&bytes[..header_len + 4]).unwrap(), group);
        }
        let bytes = packet_info(7);
        let mut duplicate = bytes.clone();
        duplicate.extend_from_slice(&bytes);
        let mut trailing = bytes.clone();
        trailing.push(0);
        for malformed in [
            vec![],
            bytes[..header_len - 1].to_vec(),
            bytes[..header_len + 3].to_vec(),
            bytes[..bytes.len() - 1].to_vec(),
            duplicate,
            trailing,
            control_message(7, header_len - 1, libc::SOL_NETLINK, libc::NETLINK_PKTINFO),
            control_message(7, bytes.len() + 1, libc::SOL_NETLINK, libc::NETLINK_PKTINFO),
            control_message(7, header_len + 3, libc::SOL_NETLINK, libc::NETLINK_PKTINFO),
            control_message(7, header_len + 4, libc::SOL_SOCKET, libc::NETLINK_PKTINFO),
            control_message(
                7,
                header_len + 4,
                libc::SOL_NETLINK,
                libc::NETLINK_PKTINFO + 1,
            ),
        ] {
            assert!(packet_group(&malformed).is_err());
        }
    }

    #[test]
    fn received_metadata_rejects_non_kernel_senders_lengths_and_truncation() {
        let info = packet_info(7);
        let mut control = [0usize; 8];
        // SAFETY: the byte slice covers exactly the initialized stack control buffer.
        let bytes = unsafe {
            std::slice::from_raw_parts_mut(
                control.as_mut_ptr().cast::<u8>(),
                std::mem::size_of_val(&control),
            )
        };
        bytes[..info.len()].copy_from_slice(&info);
        // SAFETY: these are initialized receive metadata with no dereferenced pointers.
        let mut source: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        source.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        message.msg_namelen = size_of::<libc::sockaddr_nl>() as _;
        message.msg_controllen = info.len() as _;
        assert_eq!(
            datagram_group(32, 32, &source, &message, &control).unwrap(),
            7
        );
        assert!(datagram_group(32, 31, &source, &message, &control).is_err());
        source.nl_pid = 12;
        assert!(datagram_group(32, 32, &source, &message, &control).is_err());
        source.nl_pid = 0;
        source.nl_family = libc::AF_UNIX as _;
        assert!(datagram_group(32, 32, &source, &message, &control).is_err());
        source.nl_family = libc::AF_NETLINK as _;
        message.msg_namelen -= 1;
        assert!(datagram_group(32, 32, &source, &message, &control).is_err());
        message.msg_namelen += 1;
        for flags in [libc::MSG_TRUNC, libc::MSG_CTRUNC] {
            message.msg_flags = flags;
            assert!(datagram_group(32, 32, &source, &message, &control).is_err());
        }
        message.msg_flags = 0;
        message.msg_controllen = (std::mem::size_of_val(&control) + 1) as _;
        assert!(datagram_group(32, 32, &source, &message, &control).is_err());
    }

    #[test]
    fn native_receive_supplies_kernel_unicast_packet_info() {
        let mut fib = observer();
        let mut body = [0; 16];
        body[4..8].copy_from_slice(&1u32.to_ne_bytes());
        fib.socket
            .send_datagram(&message(RTM_GETLINK, NLM_F_REQUEST, 41, &body))
            .unwrap();
        for _ in 0..64 {
            let (length, group) = fib.receive_datagram(false).unwrap().unwrap();
            if group == 0 {
                assert_eq!(header(&fib.receive[..length]).unwrap().3, 41);
                return;
            }
            fib.drain_datagram(length, group).unwrap();
        }
        panic!("kernel unicast reply exceeded the notification receive bound");
    }
}
