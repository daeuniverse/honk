use super::*;

const IFA_F_NODAD: u32 = 0x02;
const IFA_F_DADFAILED: u32 = 0x08;
const IFA_F_TENTATIVE: u32 = 0x40;
const IFA_F_PERMANENT: u32 = 0x80;
const IFA_F_NOPREFIXROUTE: u32 = 0x200;
const FIB_RULE_IIF_DETACHED: u32 = 0x08;
const FR_ACT_PROHIBIT: u8 = 8;
const RTN_BLACKHOLE: u8 = 6;
const RTPROT_STATIC: u8 = 4;
const TUN_GUARD_METRIC: u32 = 32760;
// IPv6 stores metric 0 as 1024, and IPv4 deletion treats priority 0 as a wildcard.
const TUN_CAPTURE_METRIC: u32 = 1024;

/// Borrowed TUN configuration plus the process bypass mark capture must route around.
#[derive(Clone, Copy, Debug)]
pub struct TunSpec<'a> {
    pub name: &'a str,
    pub mtu: u32,
    pub queues: u8,
    pub address4: Option<Ipv4Addr>,
    pub address6: Option<Ipv6Addr>,
    pub table: u32,
    pub rule_priority: u32,
    pub bypass_mark: u32,
    pub capture: &'a [(IpAddr, u8)],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunRouteKind {
    Blackhole,
    Unicast { oif: u32 },
}

/// One bare `RTPROT_STATIC` route in the dedicated capture table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TunRoute {
    pub table: u32,
    pub destination: IpAddr,
    pub prefix_len: u8,
    pub kind: TunRouteKind,
    pub metric: u32,
}

/// `Fwmark` carries an exact `0xffffffff` mask; `Iif` names the owned TUN.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunRuleSelector {
    Fwmark(u32),
    Iif,
    All,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunRuleAction {
    Lookup(u32),
    Prohibit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TunRule {
    pub ipv6: bool,
    pub priority: u32,
    pub selector: TunRuleSelector,
    pub action: TunRuleAction,
}

/// `Guarded` holds every rule and blackhole guard but no capture route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunStage {
    Guarded,
    Active,
}

/// Cleanup facts from one dump; `None` marks an object no TUN key represents exactly.
#[derive(Debug)]
pub struct TunReadback {
    /// Some link, of any identity, still has the recorded ifindex.
    pub link: bool,
    /// The recorded ifindex still names the expected TUN link.
    pub owned_tun: bool,
    /// Active queue count. Linux omits both counts for a single-queue TUN.
    pub num_queues: Option<u32>,
    pub num_disabled_queues: Option<u32>,
    pub addresses: Vec<(IpAddr, u8)>,
    /// Every capture-table route as `(table, destination, prefix, metric, key)`.
    pub routes: Vec<(u32, IpAddr, u8, u32, Option<TunRoute>)>,
    /// Every rule of either family in `[P, P+4]` as `(ipv6, priority, key)`.
    pub rules: Vec<(bool, u32, Option<TunRule>)>,
}

impl TunReadback {
    /// Checks the expected active count and requires zero disabled queues.
    /// Single-queue TUN may omit both counts.
    pub fn matches_queues(&self, expected: u8) -> bool {
        self.owned_tun && tun_queues_match(expected, self.num_queues, self.num_disabled_queues)
    }
}

fn tun_queues_match(expected: u8, active: Option<u32>, disabled: Option<u32>) -> bool {
    (expected == 1 && active.is_none() && disabled.is_none())
        || (expected != 0 && active == Some(u32::from(expected)) && disabled == Some(0))
}

impl TunSpec<'_> {
    /// Per enabled family, IPv4 first, in install order `P..=P+4`.
    pub fn rules(&self) -> Vec<TunRule> {
        use TunRuleAction::{Lookup, Prohibit};
        use TunRuleSelector::{All, Fwmark, Iif};
        let mark = Fwmark(self.bypass_mark);
        let shape = [
            (mark, Lookup(254)),
            (mark, Prohibit),
            (Iif, Lookup(254)),
            (Iif, Prohibit),
            (All, Lookup(self.table)),
        ];
        let mut rules = Vec::with_capacity(2 * shape.len());
        for ipv6 in self.families() {
            for (offset, (selector, action)) in (0..).zip(shape) {
                rules.push(TunRule {
                    ipv6,
                    priority: self.rule_priority.saturating_add(offset),
                    selector,
                    action,
                });
            }
        }
        rules
    }

    pub fn guard_routes(&self) -> Vec<TunRoute> {
        self.routes(TunRouteKind::Blackhole, TUN_GUARD_METRIC)
    }

    pub fn capture_routes(&self, oif: u32) -> Vec<TunRoute> {
        self.routes(TunRouteKind::Unicast { oif }, TUN_CAPTURE_METRIC)
    }

    fn routes(&self, kind: TunRouteKind, metric: u32) -> Vec<TunRoute> {
        self.capture
            .iter()
            .map(|&(destination, prefix_len)| TunRoute {
                table: self.table,
                destination,
                prefix_len,
                kind,
                metric,
            })
            .collect()
    }

    fn families(&self) -> impl Iterator<Item = bool> {
        [self.address4.map(|_| false), self.address6.map(|_| true)]
            .into_iter()
            .flatten()
    }

    fn addresses(&self) -> impl Iterator<Item = IpAddr> {
        [self.address4.map(IpAddr::V4), self.address6.map(IpAddr::V6)]
            .into_iter()
            .flatten()
    }

    /// Refuses values that would make derived keys or the reserved range inexact.
    fn validate(&self) -> io::Result<[u8; 16]> {
        let name = self.name.as_bytes();
        let network = |&(destination, prefix): &(IpAddr, u8)| match destination {
            IpAddr::V4(ip) => self.address4.is_some() && network_address(IpAddr::V4(ip), prefix),
            IpAddr::V6(ip) => self.address6.is_some() && network_address(IpAddr::V6(ip), prefix),
        };
        if name.is_empty()
            || !name
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'_' | b'.' | b'-'))
            || matches!(self.name, "lo" | "auto")
            || !(1280..=65535).contains(&self.mtu)
            || self.queues == 0
            || self.address4.is_some_and(|ip| {
                ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() || ip.is_link_local()
            })
            || self.address6.is_some_and(|ip| {
                ip.is_unspecified()
                    || ip.is_multicast()
                    || ip.is_unicast_link_local()
                    || ip.to_ipv4_mapped().is_some()
            })
            || (self.address4.is_none() && self.address6.is_none())
            || self.bypass_mark == 0
            || self.bypass_mark & honk_ebpf_common::CLASSIFIED_MARK != 0
            || matches!(self.table, 0 | 253..=255 | u32::MAX)
            || self.rule_priority == 0
            || self
                .rule_priority
                .checked_add(4)
                .is_none_or(|last| last >= 32766)
            || self.capture.is_empty()
            || self.capture.len() > 64
            || !self.capture.iter().all(network)
            || self
                .capture
                .iter()
                .enumerate()
                .any(|(index, &(address, prefix))| {
                    self.capture[..index].iter().any(|&(other, other_prefix)| {
                        let common = prefix.min(other_prefix);
                        match (address, other) {
                            (IpAddr::V4(a), IpAddr::V4(b)) => {
                                u32::from(a)
                                    .checked_shr(u32::from(32 - common))
                                    .unwrap_or(0)
                                    == u32::from(b)
                                        .checked_shr(u32::from(32 - common))
                                        .unwrap_or(0)
                            }
                            (IpAddr::V6(a), IpAddr::V6(b)) => {
                                u128::from(a)
                                    .checked_shr(u32::from(128 - common))
                                    .unwrap_or(0)
                                    == u128::from(b)
                                        .checked_shr(u32::from(128 - common))
                                        .unwrap_or(0)
                            }
                            _ => false,
                        }
                    })
                })
        {
            return Err(unsupported(
                "invalid TUN name, queues, addresses, mark, table, priority range or capture prefixes",
            ));
        }
        interface_name(name)
    }
}

pub struct Topology {
    fd: OwnedFd,
    netns_cookie: u64,
    watch: WatchState,
}

enum WatchState {
    Strict {
        invalidated: bool,
    },
    Tun {
        spec: TunWatch,
        owned: (u32, TunStage),
        invalidated: bool,
    },
}

struct TunWatch {
    name: String,
    mtu: u32,
    queues: u8,
    address4: Option<Ipv4Addr>,
    address6: Option<Ipv6Addr>,
    table: u32,
    rule_priority: u32,
    bypass_mark: u32,
    capture: Vec<(IpAddr, u8)>,
}

impl TunWatch {
    fn spec(&self) -> TunSpec<'_> {
        TunSpec {
            name: &self.name,
            mtu: self.mtu,
            queues: self.queues,
            address4: self.address4,
            address6: self.address6,
            table: self.table,
            rule_priority: self.rule_priority,
            bypass_mark: self.bypass_mark,
            capture: &self.capture,
        }
    }
}

impl Topology {
    /// Before creating the TUN: subscribes, then proves the name, addresses, capture
    /// table and `[P, P+4]` are free and each enabled family has an operator uplink.
    pub fn preflight_tun(spec: &TunSpec<'_>) -> io::Result<Self> {
        Self::watch_tun(spec, None)
    }

    /// Completes only the owned IPv6 local-route work before any guards or rules
    /// divert traffic. Foreign topology and malformed observations stay terminal.
    pub fn wait_tun_device(spec: &TunSpec<'_>, ifindex: u32) -> io::Result<()> {
        let name = spec.validate()?;
        let deadline = Instant::now() + DUMP_TIMEOUT;
        let mut watch = route_socket(true)?;
        let cookie = netns_cookie(watch.as_fd())?;
        let mut buffer = [0; RTNL_BUFFER_BYTES];
        loop {
            let ready = with_topology_dump(Some(cookie), deadline, &mut buffer, |dump| {
                dump.snapshot()?.tun_ready(spec, name, Some(ifindex), None)
            })?;
            if ready {
                return Ok(());
            }
            wait_netlink(watch.as_fd(), libc::POLLIN, deadline)?;
            watch = route_socket(true)?;
        }
    }

    /// Proves exactly the owned link, addresses, rules and guards (plus capture routes
    /// when `Active`) beside representable operator routing. Retain and watch it like
    /// [`Self::admit`]; any invalidation requires closing capture admission.
    pub fn admit_tun(spec: &TunSpec<'_>, ifindex: u32, stage: TunStage) -> io::Result<Self> {
        Self::watch_tun(spec, Some((ifindex, stage)))
    }

    fn watch_tun(spec: &TunSpec<'_>, owned: Option<(u32, TunStage)>) -> io::Result<Self> {
        let name = spec.validate()?;
        let deadline = Instant::now() + DUMP_TIMEOUT;
        let fd = route_socket(true)?;
        let netns_cookie = netns_cookie(fd.as_fd())?;
        let mut buffer = [0; RTNL_BUFFER_BYTES];
        with_topology_dump(Some(netns_cookie), deadline, &mut buffer, |dump| {
            dump.snapshot()?.admit_tun(spec, name, owned)
        })?;
        let mut topology = Self {
            fd,
            netns_cookie,
            watch: match owned {
                Some(owned) => WatchState::Tun {
                    spec: TunWatch {
                        name: spec.name.to_owned(),
                        mtu: spec.mtu,
                        queues: spec.queues,
                        address4: spec.address4,
                        address6: spec.address6,
                        table: spec.table,
                        rule_priority: spec.rule_priority,
                        bypass_mark: spec.bypass_mark,
                        capture: spec.capture.to_vec(),
                    },
                    owned,
                    invalidated: false,
                },
                None => WatchState::Strict { invalidated: false },
            },
        };
        let changed = if owned.is_some() {
            topology.check_tun_changed_until(deadline, &mut buffer)?
        } else {
            topology.check_changed()?
        };
        if changed {
            return Err(unsupported("routing topology changed during admission"));
        }
        Ok(topology)
    }

    /// Sticky invalidation on lost authority or an owned TUN object change.
    /// TUN notifications concerning other objects trigger an admission recheck.
    pub fn check_changed(&mut self) -> io::Result<bool> {
        if matches!(self.watch, WatchState::Tun { .. }) {
            return self.check_tun_changed();
        }
        let invalidated = match &mut self.watch {
            WatchState::Strict { invalidated } => invalidated,
            WatchState::Tun { .. } => unreachable!(),
        };
        if *invalidated {
            return Ok(true);
        }
        let mut byte = [0u8; 1];
        loop {
            // SAFETY: byte is writable; MSG_TRUNC discards the entire datagram.
            let n = unsafe {
                libc::recv(
                    self.fd.as_raw_fd(),
                    byte.as_mut_ptr().cast(),
                    1,
                    libc::MSG_DONTWAIT | libc::MSG_TRUNC,
                )
            };
            if n >= 0 {
                *invalidated = true;
                return Ok(true);
            }
            let error = io::Error::last_os_error();
            match error.kind() {
                io::ErrorKind::WouldBlock => return Ok(false),
                io::ErrorKind::Interrupted => continue,
                _ => {
                    *invalidated = true;
                    return Err(error);
                }
            }
        }
    }

    /// Classifies notifications and rechecks the admitted TUN dependencies.
    pub fn check_tun_changed(&mut self) -> io::Result<bool> {
        self.check_tun_changed_until(Instant::now() + DUMP_TIMEOUT, &mut [0; RTNL_BUFFER_BYTES])
    }

    fn check_tun_changed_until(
        &mut self,
        deadline: Instant,
        buffer: &mut [u8],
    ) -> io::Result<bool> {
        let WatchState::Tun {
            spec,
            owned,
            invalidated,
        } = &mut self.watch
        else {
            return Err(unsupported("watcher has no admitted TUN custody"));
        };
        if *invalidated {
            return Ok(true);
        }
        let result = (|| {
            let mut changed = false;
            let spec = spec.spec();
            for turn in 0..64 {
                let n = match receive_netlink(
                    self.fd.as_fd(),
                    buffer,
                    "invalid topology notification sender or extent",
                ) {
                    Ok(n) => n,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => return Err(error),
                };
                if tun_notifications(&buffer[..n], &spec, owned.0)? {
                    return Ok(true);
                }
                changed = true;
                if turn == 63 {
                    return Err(malformed("topology notification drain bound exceeded"));
                }
            }
            if changed {
                let name = spec.validate()?;
                with_topology_dump(Some(self.netns_cookie), deadline, buffer, |dump| {
                    dump.snapshot()?.admit_tun(&spec, name, Some(*owned))
                })?;
            }
            Ok(false)
        })();
        if !matches!(result, Ok(false)) {
            *invalidated = true;
        }
        result
    }
}

fn tun_notifications(bytes: &[u8], spec: &TunSpec<'_>, ifindex: u32) -> io::Result<bool> {
    let mut owned_changed = false;
    for message in messages(bytes, TailPolicy::StrictPadding) {
        let message = message?;
        if message.flags & NLM_F_DUMP_INTR != 0 {
            return Err(malformed("interrupted topology notification"));
        }
        let body = message.body;
        let normalized = match message.kind {
            16 | 17 => 16,
            20 | 21 => 20,
            24 | 25 => 24,
            32 | 33 => 32,
            _ => return Err(malformed("unexpected topology notification")),
        };
        let mut parsed = Snapshot::default();
        parsed.push(normalized, body)?;
        owned_changed |= parsed.links.iter().any(|link| link.index == ifindex)
            || parsed
                .addresses
                .iter()
                .any(|address| address.index == ifindex)
            || parsed
                .routes
                .iter()
                .any(|route| route.table == spec.table || route.output == ifindex)
            || parsed.rules.iter().any(|rule| {
                rule.table == spec.table
                    || (spec.rule_priority..=spec.rule_priority + 4).contains(&rule.priority)
            });
    }
    Ok(owned_changed)
}

impl AsFd for Topology {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl AsRawFd for Topology {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.fd.as_raw_fd()
    }
}

/// Reads cleanup evidence without requiring the topology to remain admissible.
/// Unrepresentable occupants retain their slot and have no deletable key.
pub fn tun_readback(spec: &TunSpec<'_>, ifindex: u32) -> io::Result<TunReadback> {
    spec.validate()?;
    with_startup_dump(|dump| dump.snapshot()?.tun_readback(spec, ifindex))
}

impl Snapshot {
    fn admit_tun(
        &self,
        spec: &TunSpec<'_>,
        name: [u8; 16],
        owned: Option<(u32, TunStage)>,
    ) -> io::Result<()> {
        if self.tun_ready(
            spec,
            name,
            owned.map(|(index, _)| index),
            owned.map(|(_, stage)| stage),
        )? {
            Ok(())
        } else {
            Err(unsupported("owned TUN address lacks its exact local route"))
        }
    }

    fn tun_ready(
        &self,
        spec: &TunSpec<'_>,
        name: [u8; 16],
        ifindex: Option<u32>,
        stage: Option<TunStage>,
    ) -> io::Result<bool> {
        let mut indices = HashSet::new();
        let mut names = HashSet::new();
        let vrf = interface_name(b"vrf")?;
        for link in &self.links {
            if link.index == 0
                || !indices.insert(link.index)
                || link.name.is_none_or(|name| !names.insert(name))
                || link.kind == Some(vrf)
            {
                return Err(unsupported("TUN requires unique named links without VRFs"));
            }
        }
        if let Some(index) = ifindex {
            let link = self
                .links
                .iter()
                .find(|link| link.index == index && link.is_owned_tun(name, spec.mtu))
                .ok_or_else(|| unsupported("owned TUN name, MTU, kind, flags or master changed"))?;
            if !tun_queues_match(spec.queues, link.tun_queues, link.tun_disabled_queues) {
                return Err(unsupported(
                    "owned TUN active or disabled queue count changed",
                ));
            }
        } else if self.links.iter().any(|link| link.name == Some(name)) {
            return Err(unsupported("TUN name is already occupied"));
        }
        let expected_addresses: Vec<_> = spec.addresses().collect();
        let mut found_addresses = HashSet::new();
        for address in &self.addresses {
            if Some(address.index) == ifindex {
                let flags = IFA_F_PERMANENT
                    | IFA_F_NOPREFIXROUTE
                    | if address.family == 10 { IFA_F_NODAD } else { 0 };
                if !expected_addresses.contains(&address.address)
                    || !found_addresses.insert(address.address)
                    || address.prefix_len != if address.family == 2 { 32 } else { 128 }
                    || address.flags != flags
                    || address.scope != 0
                    || address.peer.is_some()
                    || address.unsupported
                    || !address.permanent
                    || address.label.is_some_and(|label| label != name)
                {
                    return Err(unsupported(
                        "owned TUN addresses do not match the exact permanent host keys",
                    ));
                }
            } else if expected_addresses.contains(&address.address)
                || address
                    .peer
                    .is_some_and(|peer| expected_addresses.contains(&peer))
            {
                return Err(unsupported(
                    "TUN address is already occupied on another link",
                ));
            }
        }
        if ifindex.is_some() && found_addresses.len() != expected_addresses.len() {
            return Err(unsupported("owned TUN address is missing"));
        }
        let mut ready = true;
        if let Some(index) = ifindex {
            for address in &expected_addresses {
                let family = if address.is_ipv4() { 2 } else { 10 };
                let prefix = if address.is_ipv4() { 32 } else { 128 };
                let mut local = self.routes.iter().filter(|route| {
                    route.family == family
                        && route.table == 255
                        && route.destination == Some(*address)
                        && route.prefix_len == prefix
                });
                match (local.next(), local.next()) {
                    (None, None) if address.is_ipv6() => ready = false,
                    (Some(route), None) if route.kind == 2 && route.output == index => {}
                    _ => {
                        return Err(unsupported(
                            "owned TUN local route is missing, conflicting or duplicated",
                        ));
                    }
                }
            }
        }
        let expected_rules = spec.rules();
        let mut seen_rules = Vec::with_capacity(expected_rules.len());
        for rule in &self.rules {
            let reserved = (spec.rule_priority..=spec.rule_priority + 4).contains(&rule.priority);
            if reserved {
                let key = ifindex.zip(stage).and_then(|(index, _)| {
                    self.tun_rule_key(spec, &expected_rules, rule, index, false)
                });
                if key.is_none() || seen_rules.contains(&key) {
                    return Err(unsupported(
                        "TUN priority range contains a foreign or duplicate rule",
                    ));
                }
                seen_rules.push(key);
            } else if rule.table == spec.table {
                return Err(unsupported("another rule references the TUN capture table"));
            } else if matches!(rule.family, 2 | 10) && !Self::system_tun_rule(rule) {
                return Err(unsupported(
                    "TUN requires only standard local, main and default operator rules",
                ));
            }
        }
        if stage.is_some() && seen_rules.len() != expected_rules.len() {
            return Err(unsupported(
                "TUN requires all five exact rules per enabled family",
            ));
        }
        for ipv6 in spec.families() {
            let family = if ipv6 { 10 } else { 2 };
            for (priority, required) in [(0, true), (32766, true), (32767, false)] {
                let count = self
                    .rules
                    .iter()
                    .filter(|rule| rule.family == family && rule.priority == priority)
                    .count();
                if count > 1 || (required && count != 1) {
                    return Err(unsupported(
                        "TUN requires unique standard local and main rules",
                    ));
                }
            }
        }
        let mut expected_routes = if stage.is_some() {
            spec.guard_routes()
        } else {
            Vec::new()
        };
        if let (Some(index), Some(TunStage::Active)) = (ifindex, stage) {
            expected_routes.extend(spec.capture_routes(index));
        }
        let mut seen_routes = Vec::with_capacity(expected_routes.len());
        for route in &self.routes {
            if route.table == spec.table {
                let key = ifindex
                    .zip(stage)
                    .and_then(|(index, _)| self.tun_route_key(spec, route, index));
                if key.is_none_or(|key| !expected_routes.contains(&key))
                    || seen_routes.contains(&key)
                {
                    return Err(unsupported(
                        "TUN capture table contains a foreign, wrong-stage or duplicate route",
                    ));
                }
                seen_routes.push(key);
            } else if matches!(route.family, 2 | 10) && route.table == 255 {
                let own_local = route.kind == 2
                    && route.prefix_len == if route.family == 2 { 32 } else { 128 }
                    && route
                        .destination
                        .is_some_and(|destination| expected_addresses.contains(&destination));
                if route.unsupported
                    || route.flags != 0
                    || !matches!(route.kind, 2..=5)
                    || (Some(route.output) == ifindex && !own_local && !route.native_multicast)
                {
                    return Err(unsupported(
                        "TUN requires representable local routes without alternate capture paths",
                    ));
                }
            } else if matches!(route.family, 2 | 10) && matches!(route.table, 253 | 254) {
                if !self.operator_tun_route(route, ifindex) {
                    return Err(unsupported(
                        "operator main/default routes must be verifiable and avoid the TUN",
                    ));
                }
            } else if route.output != 0 && Some(route.output) == ifindex {
                return Err(unsupported("another routing table selects the owned TUN"));
            }
        }
        if stage.is_some() && seen_routes.len() != expected_routes.len() {
            return Err(unsupported(
                "TUN capture table is missing an exact guard or active route",
            ));
        }
        for ipv6 in spec.families() {
            let family = if ipv6 { 10 } else { 2 };
            if !self.routes.iter().any(|route| {
                route.family == family && route.table == 254 && route.kind == 1 && route.default
                    && self.addresses.iter().any(|address| {
                        address.family == family && address.index == route.output
                            && address.unicast_source && address.preferred && address.scope == 0
                            && address.flags & (IFA_F_TENTATIVE | IFA_F_DADFAILED | 0x20) == 0
                            && (family != 10 || !matches!(address.address, IpAddr::V6(ip) if ip.is_unicast_link_local() || ip.to_ipv4_mapped().is_some()))
                            && route.source.is_none_or(|source| source == address.address)
                    })
            }) {
                return Err(unsupported("each enabled TUN family needs a non-TUN main default and usable uplink source"));
            }
        }
        Ok(ready)
    }

    fn tun_link(&self, spec: &TunSpec<'_>, index: u32) -> bool {
        let Ok(name) = interface_name(spec.name.as_bytes()) else {
            return false;
        };
        self.links
            .iter()
            .any(|link| link.index == index && link.is_owned_tun(name, spec.mtu))
    }

    fn system_tun_rule(rule: &Rule) -> bool {
        !rule.unsupported
            && rule.flags == 0
            && rule.action == 1
            && rule.mark.is_none()
            && rule.mask == 0
            && rule.iif.is_none()
            && matches!(
                (rule.priority, rule.table),
                (0, 255) | (32766, 254) | (32767, 253)
            )
    }

    fn operator_tun_route(&self, route: &Route, owned: Option<u32>) -> bool {
        if route.unsupported
            || route.flags != 0
            || !matches!(route.scope, 0 | 253)
            || !matches!(route.kind, 1 | RTN_BLACKHOLE | 7 | FR_ACT_PROHIBIT | 9)
        {
            return false;
        }
        if route.kind != 1 {
            return (route.output == 0
                || (route.family == 10
                    && self
                        .links
                        .iter()
                        .any(|link| link.index == route.output && link.loopback)))
                && route.gateway.is_none()
                && route.source.is_none();
        }
        Some(route.output) != owned
            && self.links.iter().any(|link| {
                let direct_link = link.kind.is_none()
                    || [
                        b"veth".as_slice(),
                        b"bridge",
                        b"bond",
                        b"vlan",
                        b"macvlan",
                        b"ipvlan",
                        b"team",
                    ]
                    .iter()
                    .any(|kind| interface_name(kind).ok() == link.kind);
                link.index == route.output
                    && link.flags & 1 != 0
                    && !link.loopback
                    && link.master == 0
                    && direct_link
            })
            && route.source.is_none_or(|source| {
                self.addresses.iter().any(|address| {
                    address.index == route.output
                        && address.address == source
                        && address.unicast_source
                        && address.preferred
                        && address.flags & (IFA_F_TENTATIVE | IFA_F_DADFAILED | 0x20) == 0
                })
            })
    }

    fn tun_rule_key(
        &self,
        spec: &TunSpec<'_>,
        expected: &[TunRule],
        rule: &Rule,
        ifindex: u32,
        cleanup: bool,
    ) -> Option<TunRule> {
        if rule.unsupported || !matches!(rule.family, 2 | 10) {
            return None;
        }
        let name = interface_name(spec.name.as_bytes()).ok()?;
        let selector = match (rule.mark, rule.mask, rule.iif) {
            (Some(mark), u32::MAX, None) => TunRuleSelector::Fwmark(mark),
            (None, 0, Some(iif)) if iif == name => TunRuleSelector::Iif,
            (None, 0, None) => TunRuleSelector::All,
            _ => return None,
        };
        let detached = cleanup
            && selector == TunRuleSelector::Iif
            && !self
                .links
                .iter()
                .any(|link| link.index == ifindex || link.name == Some(name));
        if rule.flags != if detached { FIB_RULE_IIF_DETACHED } else { 0 } {
            return None;
        }
        if selector == TunRuleSelector::Iif && !detached && !self.tun_link(spec, ifindex) {
            return None;
        }
        let action = match (rule.action, rule.table) {
            (1, table) if table != 0 => TunRuleAction::Lookup(table),
            (FR_ACT_PROHIBIT, 0) => TunRuleAction::Prohibit,
            _ => return None,
        };
        let key = TunRule {
            ipv6: rule.family == 10,
            priority: rule.priority,
            selector,
            action,
        };
        expected.contains(&key).then_some(key)
    }

    fn tun_route_key(&self, spec: &TunSpec<'_>, route: &Route, ifindex: u32) -> Option<TunRoute> {
        if route.unsupported
            || route.protocol != RTPROT_STATIC
            || route.flags != 0
            || route.gateway.is_some()
            || route.source.is_some()
            || route.preference != 0
        {
            return None;
        }
        let kind = match route.kind {
            RTN_BLACKHOLE
                if route.scope == 0
                    && (route.output == 0
                        || (route.family == 10
                            && self
                                .links
                                .iter()
                                .any(|link| link.index == route.output && link.loopback))) =>
            {
                TunRouteKind::Blackhole
            }
            1 if ifindex != 0
                && route.output == ifindex
                && self.tun_link(spec, ifindex)
                && route.scope == if route.family == 2 { 253 } else { 0 } =>
            {
                TunRouteKind::Unicast { oif: ifindex }
            }
            _ => return None,
        };
        let key = TunRoute {
            table: route.table,
            destination: route.destination?,
            prefix_len: route.prefix_len,
            kind,
            metric: route.metric,
        };
        let metric = match kind {
            TunRouteKind::Blackhole => TUN_GUARD_METRIC,
            TunRouteKind::Unicast { .. } => TUN_CAPTURE_METRIC,
        };
        (key.table == spec.table
            && key.metric == metric
            && spec.capture.contains(&(key.destination, key.prefix_len)))
        .then_some(key)
    }

    fn tun_readback(&self, spec: &TunSpec<'_>, ifindex: u32) -> io::Result<TunReadback> {
        let expected_rules = spec.rules();
        let mut links = self.links.iter().filter(|link| link.index == ifindex);
        let link = links.next();
        if links.next().is_some() {
            return Err(malformed("duplicate TUN readback ifindex"));
        }
        let name = interface_name(spec.name.as_bytes())?;
        let kind = interface_name(b"tun")?;
        let tun = link.filter(|link| {
            link.name == Some(name) && link.kind == Some(kind) && link.arphrd == libc::ARPHRD_NONE
        });
        let mut readback = TunReadback {
            link: link.is_some(),
            owned_tun: tun.is_some(),
            num_queues: tun.and_then(|link| link.tun_queues),
            num_disabled_queues: tun.and_then(|link| link.tun_disabled_queues),
            addresses: self
                .addresses
                .iter()
                .filter(|address| address.index == ifindex)
                .map(|address| (address.address, address.prefix_len))
                .collect(),
            routes: Vec::new(),
            rules: Vec::new(),
        };
        for route in self.routes.iter().filter(|route| route.table == spec.table) {
            let destination = route
                .destination
                .ok_or_else(|| malformed("unrepresentable route in TUN cleanup table"))?;
            readback.routes.push((
                route.table,
                destination,
                route.prefix_len,
                route.metric,
                self.tun_route_key(spec, route, ifindex),
            ));
        }
        for rule in self
            .rules
            .iter()
            .filter(|rule| (spec.rule_priority..=spec.rule_priority + 4).contains(&rule.priority))
        {
            if !matches!(rule.family, 2 | 10) {
                return Err(unsupported(
                    "unrepresentable rule family in TUN cleanup priority range",
                ));
            }
            readback.rules.push((
                rule.family == 10,
                rule.priority,
                self.tun_rule_key(spec, &expected_rules, rule, ifindex, true),
            ));
        }
        Ok(readback)
    }
}

#[cfg(test)]
mod tests;
