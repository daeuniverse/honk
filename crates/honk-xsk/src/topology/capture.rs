use super::*;

#[derive(Clone, Debug)]
pub struct CaptureRealm {
    pub realm_id: u32,
    pub name: String,
    pub logical_ifindex: u32,
    pub root_ifindex: u32,
    pub mtu: u32,
    pub mac: [u8; 6],
    pub vlan_count: u32,
    pub tpid: [u16; 2],
    pub vid: [u16; 2],
    pub members: Vec<String>,
}

fn link_name(link: &Link) -> io::Result<String> {
    let name = link
        .name
        .ok_or_else(|| malformed("capture link has no name"))?;
    let end = name
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(name.len());
    std::str::from_utf8(&name[..end])
        .map(str::to_owned)
        .map_err(|_| malformed("invalid capture link name"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LanSpec<'a> {
    pub name: &'a str,
    pub optional: bool,
}

#[derive(Debug)]
pub struct L3Lan<'a> {
    pub spec: LanSpec<'a>,
    /// None means waiting for the link; a present link can be administratively down.
    pub initial: Option<AuxLinkInfo>,
}

#[derive(Debug)]
pub struct CapturePartition<'a> {
    pub physical_lan: Vec<CaptureRealm>,
    pub physical_wan: Vec<CaptureRealm>,
    pub l3_lan: Vec<L3Lan<'a>>,
}

#[derive(Debug)]
pub struct CaptureIssue<'a> {
    pub device: &'a str,
    pub reason: io::Error,
}

pub type CaptureAdmission<'a> = Result<CapturePartition<'a>, Vec<CaptureIssue<'a>>>;

/// Only a complete dump can admit or refuse individual interfaces.
pub fn partition_capture<'a>(
    lan: &[LanSpec<'a>],
    wan: &'a [String],
) -> io::Result<CaptureAdmission<'a>> {
    with_capture_snapshot(|snapshot| Ok(partition_snapshot(snapshot, lan, wan)))
}

pub fn capture_layout(names: &[String]) -> io::Result<Vec<CaptureRealm>> {
    if names.len() > 16 {
        return Err(unsupported("capture exceeds 16 configured roots"));
    }
    if names.is_empty() {
        return Ok(Vec::new());
    }
    partition_capture(&[], names)?
        .map(|layout| layout.physical_wan)
        .map_err(|issues| {
            issues
                .into_iter()
                .next()
                .expect("rejected capture has an issue")
                .reason
        })
}

pub fn check_gateway_defaults(captured: &[u32]) -> io::Result<()> {
    with_capture_snapshot(|snapshot| snapshot.gateway_defaults(captured))
}

fn with_capture_snapshot<T>(
    mut inspect: impl FnMut(&mut Snapshot) -> io::Result<T>,
) -> io::Result<T> {
    with_startup_dump(|dump| {
        let mut snapshot = dump.snapshot()?;
        dump.append(5, RTM_GETNEXTHOP, 8, &mut snapshot)?;
        inspect(&mut snapshot)
    })
}

fn partition_snapshot<'a>(
    snapshot: &mut Snapshot,
    lan: &[LanSpec<'a>],
    wan: &'a [String],
) -> CaptureAdmission<'a> {
    snapshot.links.sort_unstable_by_key(|link| link.index);
    let named = |name: &str| snapshot.aux_link(interface_name(name.as_bytes())?);
    let absent = || unsupported("configured capture link is absent");
    let mut l3_lan = Vec::new();
    let mut roots = Vec::new();
    for &spec in lan {
        let physical = named(spec.name).and_then(|link| {
            let initial = match link {
                Some(link) if spec.optional && link.arphrd == libc::ARPHRD_ETHER => {
                    return Err(unsupported(
                        "Ethernet capture does not support optional '?'",
                    ));
                }
                Some(link) if link.arphrd == libc::ARPHRD_ETHER => return Ok(Some(link)),
                Some(link) => {
                    let info = AuxLinkInfo::from_link(link)?;
                    snapshot.check_aux_defaults(info.ifindex)?;
                    Some(info)
                }
                None if spec.optional => None,
                None => return Err(absent()),
            };
            l3_lan.push(L3Lan { spec, initial });
            Ok(None)
        });
        if let Some(root) = physical.transpose() {
            roots.push((spec.name, root));
        }
    }
    let lan_end = roots.len();
    roots.extend(wan.iter().map(|name| {
        (
            name.as_str(),
            named(name).and_then(|link| link.ok_or_else(absent)),
        )
    }));

    let mut realms = Vec::new();
    let mut captured = Vec::new();
    let mut lan_realms = 0;
    let mut admitted = 0;
    for (port, (name, result)) in roots.iter_mut().enumerate() {
        let Ok(root) = *result else { continue };
        let start = realms.len();
        let members = captured.len();
        let layout = if admitted == 16 {
            Err(unsupported("capture exceeds 16 configured roots"))
        } else {
            capture_layout_snapshot(snapshot, name, root, port, &mut realms, &mut captured)
        };
        match layout {
            Ok(()) => {
                admitted += 1;
                if port < lan_end {
                    lan_realms = realms.len();
                }
            }
            Err(reason) => {
                realms.truncate(start);
                captured.truncate(members);
                *result = Err(reason);
            }
        }
    }
    let veth = interface_name(b"veth").ok();
    for link in &snapshot.links {
        if link.index != link.parent
            && link.kind != veth
            && let Some(&(_, port)) = captured.iter().find(|(index, _)| *index == link.parent)
            && !realms
                .iter()
                .any(|realm| realm.logical_ifindex == link.index)
        {
            roots[port].1 = Err(unsupported(
                "physical capture member has an unadmitted upper",
            ));
        }
    }
    let issues: Vec<_> = roots
        .into_iter()
        .filter_map(|(device, result)| result.err().map(|reason| CaptureIssue { device, reason }))
        .collect();
    if !issues.is_empty() {
        return Err(issues);
    }
    let physical_wan = if lan_realms == 0 {
        std::mem::take(&mut realms)
    } else {
        realms.split_off(lan_realms)
    };
    Ok(CapturePartition {
        physical_lan: realms,
        physical_wan,
        l3_lan,
    })
}

fn capture_layout_snapshot(
    snapshot: &Snapshot,
    name: &str,
    root: &Link,
    port: usize,
    realms: &mut Vec<CaptureRealm>,
    captured: &mut Vec<(u32, usize)>,
) -> io::Result<()> {
    let veth = Some(interface_name(b"veth")?);
    if root.master != 0 || root.arphrd != libc::ARPHRD_ETHER || root.loopback {
        return Err(unsupported("capture root is not independent Ethernet"));
    }
    let members: Vec<_> = if root.kind == Some(interface_name(b"bond")?) {
        if root
            .bond
            .is_none_or(|(mode, hash)| mode != 4 || !matches!(hash, 0..=4))
        {
            return Err(unsupported(
                "bond capture requires 802.3ad and a supported transmit hash policy",
            ));
        }
        snapshot
            .links
            .iter()
            .filter(|link| link.master == root.index)
            .collect()
    } else {
        if root.kind.is_some() && root.kind != veth {
            return Err(unsupported("unsupported capture root kind"));
        }
        vec![root]
    };
    if members.is_empty() || members.len() > 64 {
        return Err(unsupported(
            "bond has no admitted members or exceeds 64 members",
        ));
    }
    let mut member_names = Vec::with_capacity(members.len());
    for member in members {
        if member.arphrd != libc::ARPHRD_ETHER || (member.kind.is_some() && member.kind != veth) {
            return Err(unsupported("bond member is not physical Ethernet or veth"));
        }
        if captured.iter().any(|(index, _)| *index == member.index) {
            return Err(unsupported("capture roots overlap"));
        }
        captured.push((member.index, port));
        member_names.push(link_name(member)?);
    }
    if realms.len() == 64 {
        return Err(unsupported("capture exceeds 64 logical realms"));
    }
    let start = realms.len();
    realms.push(CaptureRealm {
        realm_id: (start + 1) as u32,
        name: name.to_owned(),
        logical_ifindex: root.index,
        root_ifindex: root.index,
        mtu: root.mtu.ok_or_else(|| malformed("missing capture MTU"))?,
        mac: root.mac,
        vlan_count: 0,
        tpid: [0; 2],
        vid: [0; 2],
        members: member_names,
    });
    let mut cursor = start;
    while cursor < realms.len() {
        let parent_index = realms[cursor].logical_ifindex;
        for link in snapshot.links.iter().filter(|link| {
            link.parent == parent_index && link.index != parent_index && link.kind != veth
        }) {
            let parent = &realms[cursor];
            let Some((protocol, id)) = link
                .vlan
                .filter(|_| link.master == 0 && parent.vlan_count < 2)
            else {
                return Err(unsupported("unsupported capture upper or VLAN depth"));
            };
            if realms
                .iter()
                .any(|realm| realm.logical_ifindex == link.index)
            {
                return Err(unsupported("cyclic or overlapping capture upper"));
            }
            if realms.len() == 64 {
                return Err(unsupported("capture exceeds 64 logical realms"));
            }
            let mut realm = CaptureRealm {
                realm_id: (realms.len() + 1) as u32,
                name: link_name(link)?,
                logical_ifindex: link.index,
                root_ifindex: root.index,
                mtu: parent
                    .mtu
                    .min(link.mtu.ok_or_else(|| malformed("missing VLAN MTU"))?),
                mac: link.mac,
                vlan_count: parent.vlan_count + 1,
                tpid: parent.tpid,
                vid: parent.vid,
                members: parent.members.clone(),
            };
            realm.tpid[parent.vlan_count as usize] = protocol;
            realm.vid[parent.vlan_count as usize] = id;
            realms.push(realm);
        }
        cursor += 1;
    }
    if realms[start..]
        .iter()
        .any(|realm| realm.mtu < 1280 || realm.mac == [0; 6] || realm.mac[0] & 1 != 0)
    {
        return Err(unsupported(
            "capture realm requires unicast MAC and MTU >=1280",
        ));
    }
    Ok(())
}

pub struct CaptureWatch {
    fd: OwnedFd,
    buffer: CaptureBuffer,
    links: Vec<Link>,
    programs: Vec<(u32, u32)>,
    invalidated: bool,
    ipv4_broadcasts: [Ipv4Addr; MAX_BROADCASTS],
    broadcast_count: usize,
}

impl CaptureWatch {
    pub fn new(indices: &[u32], budget: &Arc<MemoryBudget>) -> io::Result<Self> {
        let mut buffer = CaptureBuffer::new(budget)?;
        let deadline = Instant::now() + DUMP_TIMEOUT;
        let fd = route_socket(RouteWatch::LinkAndAddr)?;
        let current = with_topology_dump(
            Some(netns_cookie(fd.as_fd())?),
            deadline,
            &mut buffer.bytes,
            |dump| dump.snapshot(),
        )?;
        let mut links = Vec::new();
        for index in indices {
            if links.iter().any(|link: &Link| link.index == *index) {
                continue;
            }
            links.push(
                current
                    .links
                    .iter()
                    .find(|link| link.index == *index)
                    .ok_or_else(|| unsupported("captured link disappeared"))?
                    .clone(),
            );
        }
        let (ipv4_broadcasts, broadcast_count) = current.ipv4_broadcasts()?;
        Ok(Self {
            fd,
            buffer,
            links,
            programs: Vec::new(),
            invalidated: false,
            ipv4_broadcasts,
            broadcast_count,
        })
    }

    pub fn ipv4_broadcasts(&self) -> &[Ipv4Addr] {
        &self.ipv4_broadcasts[..self.broadcast_count]
    }

    pub fn expect_program(&mut self, ifindex: u32, program_id: u32) {
        if let Some((_, expected)) = self
            .programs
            .iter_mut()
            .find(|(index, _)| *index == ifindex)
        {
            *expected = program_id;
        } else {
            self.programs.push((ifindex, program_id));
        }
    }

    pub fn check(&mut self) -> io::Result<TopologyDrain> {
        if self.invalidated {
            return Err(unsupported("captured topology lost authority"));
        }
        let result = drain_watch(|dirty| {
            let Some(n) = notification(self.fd.as_fd(), &mut self.buffer.bytes)? else {
                return Ok(false);
            };
            *dirty |= self.datagram(&self.buffer.bytes[..n], crate::bpf::xdp_state)?;
            Ok(true)
        });
        self.invalidated = result.is_err();
        result
    }

    fn datagram(
        &self,
        bytes: &[u8],
        mut program: impl FnMut(u32) -> io::Result<crate::XdpState>,
    ) -> io::Result<bool> {
        let mut dirty = false;
        let bond_kind = interface_name(b"bond")?;
        for message in messages(bytes, TailPolicy::StrictPadding) {
            let message = message?;
            if message.flags & NLM_F_DUMP_INTR != 0 {
                return Err(malformed("interrupted capture notification"));
            }
            let kind = message.kind;
            let normalized = match kind {
                16 | 17 => 16,
                20 | 21 => 20,
                24 | 25 => 24,
                32 | 33 => 32,
                _ => return Err(malformed("unexpected capture notification")),
            };
            let mut parsed = Snapshot::default();
            if matches!(normalized, 24 | 32) {
                if message.body.len() < 12 {
                    return Err(malformed("short route or rule notification"));
                }
                attributes(&message.body[12..], |_, _| Ok(()))?;
            } else {
                parsed.push(normalized, message.body)?;
            }
            if normalized == 20 {
                dirty = true;
            }
            for link in &parsed.links {
                if let Some(old) = self.links.iter().find(|old| old.index == link.index) {
                    if kind == 17 || !same_capture_identity(old, link) {
                        return Err(unsupported("captured link identity changed"));
                    }
                    let expected = self
                        .programs
                        .iter()
                        .find(|(index, _)| *index == link.index)
                        .map_or(0, |(_, id)| *id);
                    let state = program(link.index)?;
                    if state.prog_id != expected
                        || state.drv_prog_id != expected
                        || state.skb_prog_id != 0
                        || state.hw_prog_id != 0
                        || state.attached != u8::from(expected != 0)
                    {
                        return Err(unsupported("captured XDP program changed"));
                    }
                } else if kind == 16
                    && self
                        .links
                        .iter()
                        .any(|old| old.index == link.master && old.kind == Some(bond_kind))
                {
                    return Err(unsupported("captured link identity changed"));
                }
            }
        }
        Ok(dirty)
    }
}

fn same_capture_identity(a: &Link, b: &Link) -> bool {
    a.index == b.index
        && a.mtu == b.mtu
        && a.master == b.master
        && a.mac == b.mac
        && a.rx_queues == b.rx_queues
        && a.tx_queues == b.tx_queues
        && a.parent == b.parent
        && a.kind == b.kind
        && a.vlan == b.vlan
        && a.bond == b.bond
}

impl AsFd for CaptureWatch {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}
impl AsRawFd for CaptureWatch {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

impl Snapshot {
    pub(super) fn gateway_defaults(&self, captured: &[u32]) -> io::Result<()> {
        for family in [2, 10] {
            let enabled = self.addresses.iter().any(|address| {
                address.family == family && address.scope == 0 && address.unicast_source
            });
            let mut found = false;
            for route in self
                .routes
                .iter()
                .filter(|route| route.family == family && route.default)
            {
                if route.gateway_unsupported {
                    return Err(unsupported("unrepresentable default route"));
                }
                if matches!(route.kind, 6..=9) {
                    continue;
                }
                if route.kind != 1 {
                    return Err(unsupported("unsupported default route action"));
                }
                found = true;
                if captured.contains(&route.output)
                    || route.outputs.iter().any(|output| captured.contains(output))
                {
                    return Err(unsupported("default route traverses captured port"));
                }
                if let Some(id) = route.nexthop {
                    self.check_gateway_nexthop(id, captured, &mut Vec::new())?;
                } else if route.output == 0 && route.outputs.is_empty() {
                    return Err(unsupported("default route has no verifiable output"));
                }
            }
            if enabled && !found {
                return Err(unsupported("enabled address family has no default route"));
            }
        }
        Ok(())
    }

    fn check_gateway_nexthop(
        &self,
        id: u32,
        captured: &[u32],
        path: &mut Vec<u32>,
    ) -> io::Result<()> {
        if path.len() == 16 || path.contains(&id) {
            return Err(unsupported("recursive gateway nexthop"));
        }
        let mut matches = self.nexthops.iter().filter(|next| next.id == id);
        let next = matches
            .next()
            .ok_or_else(|| unsupported("missing gateway nexthop"))?;
        if matches.next().is_some() || next.unsupported {
            return Err(unsupported("unrepresentable gateway nexthop"));
        }
        if captured.contains(&next.output) {
            return Err(unsupported("gateway nexthop traverses captured port"));
        }
        path.push(id);
        for child in &next.group {
            self.check_gateway_nexthop(*child, captured, path)?;
        }
        path.pop();
        Ok(())
    }

    pub(super) fn ipv4_broadcasts(&self) -> io::Result<([Ipv4Addr; MAX_BROADCASTS], usize)> {
        let mut addresses = [Ipv4Addr::UNSPECIFIED; MAX_BROADCASTS];
        let mut count = 0;
        for route in self
            .routes
            .iter()
            .filter(|route| route.family == 2 && route.table == 255 && route.kind == 3)
        {
            let address = route
                .ipv4_destination
                .filter(|_| route.simple)
                .ok_or_else(|| {
                    unsupported("native broadcast requires a simple local-table IPv4 /32")
                })?;
            if self.routes.iter().any(|other| {
                other.family == 2
                    && other.table == 255
                    && other.ipv4_destination == Some(address)
                    && other.kind != 3
            }) {
                return Err(unsupported("ambiguous local broadcast destination"));
            }
            if addresses[..count].contains(&address) {
                continue;
            }
            if count == MAX_BROADCASTS {
                return Err(unsupported(
                    "native broadcast destinations exceed bounded capacity",
                ));
            }
            addresses[count] = address;
            count += 1;
        }
        addresses[..count].sort_unstable();
        Ok((addresses, count))
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{
        address_body, attribute, capture_link_body, capture_notification, topology, xdp_address,
        xdp_route,
    };
    use super::*;

    fn lan(name: &str, optional: bool) -> LanSpec<'_> {
        LanSpec { name, optional }
    }

    fn named_link<'a>(
        snapshot: &'a mut Snapshot,
        name: &str,
        arphrd: u16,
        kind: Option<&str>,
    ) -> &'a mut Link {
        let index = snapshot.links.len() as u32 + 1;
        let mut body = capture_link_body(index, 1500, 1);
        attribute(&mut body, 3, format!("{name}\0").as_bytes());
        snapshot.push(libc::RTM_NEWLINK, &body).unwrap();
        let link = snapshot.links.last_mut().unwrap();
        link.arphrd = arphrd;
        link.kind = kind.map(|k| interface_name(k.as_bytes()).unwrap());
        link
    }

    #[test]
    fn optional_ethernet_is_refused_before_physical_layout() {
        let mut s = Snapshot::default();
        named_link(&mut s, "eth1", libc::ARPHRD_ETHER, Some("veth"));
        named_link(&mut s, "br0", libc::ARPHRD_ETHER, Some("bridge"));
        let waiting = lan("wg0", true);
        let admitted = partition_snapshot(&mut s, &[lan("eth1", false), waiting], &[]).unwrap();
        assert_eq!(admitted.physical_lan.len(), 1);
        assert_eq!(admitted.physical_lan[0].members, ["eth1"]);
        assert!(admitted.physical_wan.is_empty());
        assert_eq!(admitted.l3_lan.len(), 1);
        assert_eq!(admitted.l3_lan[0].spec, waiting);
        assert_eq!(admitted.l3_lan[0].initial, None);

        let issues = partition_snapshot(
            &mut s,
            &[
                lan("eth1", true),
                lan("br0", false),
                lan("absent", false),
                waiting,
            ],
            &[],
        )
        .unwrap_err();
        assert_eq!(
            issues.iter().map(|i| i.device).collect::<Vec<_>>(),
            ["eth1", "br0", "absent"]
        );
        assert!(issues[0].reason.to_string().contains("optional"));
        assert!(issues[1].reason.to_string().contains("root kind"));
        assert!(issues[2].reason.to_string().contains("absent"));
    }

    #[test]
    fn bare_ip_preserves_presence_and_role_in_declaration_order() {
        let mut s = Snapshot::default();
        named_link(&mut s, "wan", libc::ARPHRD_ETHER, None);
        named_link(&mut s, "up", libc::ARPHRD_NONE, Some("wireguard"));
        named_link(&mut s, "down", libc::ARPHRD_NONE, Some("tun")).flags = 0;
        named_link(&mut s, "eth1", libc::ARPHRD_ETHER, None);
        named_link(&mut s, "eth2", libc::ARPHRD_ETHER, Some("veth"));
        let wan = [String::from("wan")];
        for optional in [true, false] {
            let ports = [
                lan("eth2", false),
                lan("down", optional),
                lan("eth1", false),
                lan("up", optional),
            ];
            let layout = partition_snapshot(&mut s, &ports, &wan).unwrap();
            let order = |realm: &CaptureRealm| (realm.realm_id, realm.logical_ifindex);
            assert_eq!(
                layout.physical_lan.iter().map(order).collect::<Vec<_>>(),
                [(1, 5), (2, 4)]
            );
            assert_eq!(
                layout.physical_wan.iter().map(order).collect::<Vec<_>>(),
                [(3, 1)]
            );
            let initial: Vec<_> = layout
                .l3_lan
                .iter()
                .map(|l| {
                    let info = l.initial.unwrap();
                    (l.spec, info.ifindex, info.up)
                })
                .collect();
            assert_eq!(initial, [(ports[1], 3, false), (ports[3], 2, true)]);
        }
    }

    #[test]
    fn unsupported_ports_are_reported_independently_for_lan_and_wan() {
        let mut s = Snapshot::default();
        let l2 = [
            "vlan", "bridge", "macvlan", "ipvlan", "dummy", "team", "gretap", "erspan",
        ];
        for kind in l2 {
            named_link(&mut s, kind, libc::ARPHRD_ETHER, Some(kind));
        }
        named_link(&mut s, "member", libc::ARPHRD_ETHER, None).master = 99;
        named_link(&mut s, "bond", libc::ARPHRD_ETHER, Some("bond")).bond = Some((1, 0));
        for (name, arphrd) in [
            ("ppp", libc::ARPHRD_PPP),
            ("gre", libc::ARPHRD_IPGRE),
            ("ip6gre", 823),
            ("lo", libc::ARPHRD_LOOPBACK),
            ("rawip", ARPHRD_RAWIP),
        ] {
            named_link(&mut s, name, arphrd, None);
        }
        named_link(&mut s, "local", libc::ARPHRD_NONE, None).loopback = true;
        named_link(&mut s, "mac", libc::ARPHRD_NONE, None).has_hardware_address = true;
        named_link(&mut s, "small", libc::ARPHRD_NONE, None).mtu = Some(1279);
        named_link(&mut s, "big", libc::ARPHRD_NONE, None).big_tcp = true;
        let invalid: Vec<_> = l2
            .into_iter()
            .chain([
                "member", "bond", "ppp", "gre", "ip6gre", "lo", "rawip", "local", "mac", "small",
                "big",
            ])
            .collect();
        for optional in [false, true] {
            let ports: Vec<_> = invalid.iter().map(|name| lan(name, optional)).collect();
            let issues = partition_snapshot(&mut s, &ports, &[]).unwrap_err();
            assert_eq!(issues.iter().map(|i| i.device).collect::<Vec<_>>(), invalid);
            if optional {
                assert!(
                    issues[..l2.len() + 2]
                        .iter()
                        .all(|i| i.reason.to_string().contains("optional"))
                );
            }
        }
        named_link(&mut s, "wg", libc::ARPHRD_NONE, None);
        let wan: Vec<_> = invalid
            .into_iter()
            .chain(["wg", "missing"])
            .map(String::from)
            .collect();
        let issues = partition_snapshot(&mut s, &[], &wan).unwrap_err();
        assert_eq!(issues.iter().map(|i| i.device).collect::<Vec<_>>(), wan);
    }

    #[test]
    fn failed_roots_do_not_hide_later_member_upper_or_geometry_errors() {
        let mut s = Snapshot::default();
        let bond = named_link(&mut s, "bond", libc::ARPHRD_ETHER, Some("bond"));
        bond.bond = Some((4, 2));
        let root = bond.index;
        let member = named_link(&mut s, "member", libc::ARPHRD_ETHER, None);
        member.master = root;
        let lower = member.index;
        named_link(&mut s, "upper", libc::ARPHRD_ETHER, Some("vlan")).parent = lower;
        named_link(&mut s, "small", libc::ARPHRD_ETHER, None).mtu = Some(1279);
        let aux = named_link(&mut s, "wg", libc::ARPHRD_NONE, None).index;
        s.routes.push(xdp_route(2, 254, aux, true, 1));
        let issues = partition_snapshot(
            &mut s,
            &[lan("bond", false), lan("small", false), lan("wg", false)],
            &[],
        )
        .unwrap_err();
        assert_eq!(
            issues.iter().map(|i| i.device).collect::<Vec<_>>(),
            ["bond", "small", "wg"]
        );
        assert!(issues[0].reason.to_string().contains("unadmitted upper"));
        assert!(issues[1].reason.to_string().contains("MTU"));
        assert!(issues[2].reason.to_string().contains("default route"));
    }

    #[test]
    fn eighth_dump_partitions_only_the_completed_snapshot() {
        use super::super::tests::dump_message;

        let mut attempts = 0;
        let layout = with_topology_dump_socket(
            None,
            Instant::now() + DUMP_TIMEOUT,
            &mut [],
            || Ok((std::fs::File::open("/dev/null")?.into(), 42)),
            |_| {
                attempts += 1;
                let mut s = Snapshot::default();
                let mut body = capture_link_body(attempts, 1500, 1);
                let interrupted = attempts < 8;
                attribute(&mut body, 3, if interrupted { b"wg0\0" } else { b"eth1\0" });
                let mut bytes = dump_message(1, libc::RTM_NEWLINK, 2, &body);
                bytes.extend(dump_message(
                    1,
                    3,
                    if interrupted { NLM_F_DUMP_INTR } else { 0 },
                    &[],
                ));
                dump_datagram(&bytes, 1, libc::RTM_GETLINK, |kind, body| {
                    s.push(kind, body)
                })?;
                Ok(partition_snapshot(
                    &mut s,
                    &[lan("eth1", false), lan("wg0", true)],
                    &[],
                ))
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(attempts, 8);
        assert_eq!(layout.physical_lan[0].logical_ifindex, 8);
        assert_eq!(layout.l3_lan[0].initial, None);
    }

    #[test]
    fn numbered_bond_members_share_logical_vlan_realms() {
        let mut snapshot = topology();
        let mut root = capture_link_body(10, 1500, 1);
        attribute(&mut root, 3, b"bond0\0");
        let mut data = Vec::new();
        attribute(&mut data, 1, &[4]);
        attribute(&mut data, 14, &[2]);
        let mut info = Vec::new();
        attribute(&mut info, 1, b"bond\0");
        attribute(&mut info, 2, &data);
        attribute(&mut root, 18, &info);
        snapshot.push(16, &root).unwrap();
        for (index, name) in [(11, b"member0\0"), (12, b"member1\0")] {
            let mut member = capture_link_body(index, 1500, 1);
            attribute(&mut member, 3, name);
            attribute(&mut member, 10, &10u32.to_ne_bytes());
            snapshot.push(16, &member).unwrap();
        }
        let wan = [String::from("bond0")];
        let optional = partition_snapshot(&mut snapshot, &[lan("bond0", true)], &[]).unwrap_err();
        assert!(optional[0].reason.to_string().contains("optional"));
        let issues = partition_snapshot(&mut snapshot, &[lan("bond0", false)], &wan).unwrap_err();
        assert_eq!(issues[0].reason.to_string(), "capture roots overlap");
        let mut vlan = capture_link_body(13, 1400, 1);
        attribute(&mut vlan, 3, b"bond0.7\0");
        attribute(&mut vlan, 5, &10u32.to_ne_bytes());
        let mut vlan_data = Vec::new();
        attribute(&mut vlan_data, 1, &7u16.to_ne_bytes());
        let mut vlan_info = Vec::new();
        attribute(&mut vlan_info, 1, b"vlan\0");
        attribute(&mut vlan_info, 2, &vlan_data);
        attribute(&mut vlan, 18, &vlan_info);
        snapshot.push(16, &vlan).unwrap();
        snapshot.addresses.push(xdp_address(2, 10));
        let member = partition_snapshot(
            &mut snapshot,
            &[lan("bond0", false), lan("member1", false)],
            &[],
        )
        .unwrap_err();
        assert_eq!(member.len(), 1);
        assert_eq!(member[0].device, "member1");
        let realms = partition_snapshot(&mut snapshot, &[], &["bond0".into()])
            .unwrap()
            .physical_wan;
        assert_eq!(realms.len(), 2);
        assert_eq!(realms[0].logical_ifindex, 10);
        assert_eq!(realms[0].root_ifindex, 10);
        assert_eq!(realms[0].members, ["member0", "member1"]);
        assert_eq!(realms[1].members, realms[0].members);
        assert_eq!(realms[1].logical_ifindex, 13);
        assert_eq!(realms[1].root_ifindex, 10);
        assert_eq!(realms[1].vlan_count, 1);
        assert_eq!(realms[1].tpid, [0x8100, 0]);
        assert_eq!(realms[1].vid, [7, 0]);
        snapshot
            .links
            .iter_mut()
            .find(|link| link.index == 10)
            .unwrap()
            .bond = Some((4, 5));
        assert!(partition_snapshot(&mut snapshot, &[], &["bond0".into()]).is_err());
    }

    #[test]
    fn capture_watch_ignores_carrier_statistics_and_other_devices() {
        let mut snapshot = Snapshot::default();
        snapshot
            .push(16, &capture_link_body(2, 1500, 0x10001))
            .unwrap();
        let watch = CaptureWatch {
            fd: route_socket(RouteWatch::None).unwrap(),
            buffer: CaptureBuffer::new(&MemoryBudget::new(RTNL_BUFFER_BYTES)).unwrap(),
            links: snapshot.links,
            programs: Vec::new(),
            invalidated: false,
            ipv4_broadcasts: [Ipv4Addr::UNSPECIFIED; MAX_BROADCASTS],
            broadcast_count: 0,
        };
        let mut carrier = capture_link_body(2, 1500, 1);
        attribute(&mut carrier, 23, &[0; 32]);
        assert!(
            !watch
                .datagram(&capture_notification(16, &carrier), |_| Ok(
                    crate::XdpState::default()
                ))
                .unwrap()
        );
        for kind in [16, 17] {
            let mut other = vec![0; 16];
            other[2..4].copy_from_slice(&512u16.to_ne_bytes());
            other[4..8].copy_from_slice(&9u32.to_ne_bytes());
            attribute(&mut other, 3, b"pppoe0\0");
            assert!(
                !watch
                    .datagram(&capture_notification(kind, &other), |_| panic!(
                        "unrelated program readback"
                    ))
                    .unwrap()
            );
        }
        let address = address_body(10, 9, &[0x20; 16], None);
        assert!(
            watch
                .datagram(&capture_notification(20, &address), |_| panic!(
                    "address program readback"
                ))
                .unwrap()
        );
        for kind in [24, 25, 32, 33] {
            let mut body = vec![0; 12];
            body[0] = 2;
            attribute(&mut body, 99, &[1, 2, 3, 4]);
            assert!(
                !watch
                    .datagram(&capture_notification(kind, &body), |_| panic!(
                        "route or rule program readback"
                    ))
                    .unwrap()
            );
        }
    }

    #[test]
    fn capture_watch_rejects_new_captured_bond_member() {
        let mut snapshot = Snapshot::default();
        let mut bond = capture_link_body(10, 1500, 1);
        let mut info = Vec::new();
        attribute(&mut info, 1, b"bond\0");
        attribute(&mut bond, 18, &info);
        snapshot.push(16, &bond).unwrap();
        let watch = CaptureWatch {
            fd: route_socket(RouteWatch::None).unwrap(),
            buffer: CaptureBuffer::new(&MemoryBudget::new(RTNL_BUFFER_BYTES)).unwrap(),
            links: snapshot.links,
            programs: Vec::new(),
            invalidated: false,
            ipv4_broadcasts: [Ipv4Addr::UNSPECIFIED; MAX_BROADCASTS],
            broadcast_count: 0,
        };
        assert!(
            !watch
                .datagram(&capture_notification(16, &bond), |_| Ok(
                    crate::XdpState::default()
                ))
                .unwrap()
        );
        let mut member = capture_link_body(11, 1500, 1);
        attribute(&mut member, 10, &10u32.to_ne_bytes());
        assert!(
            watch
                .datagram(&capture_notification(16, &member), |_| panic!(
                    "unknown program readback"
                ))
                .is_err()
        );
        let mut other = capture_link_body(11, 1500, 1);
        attribute(&mut other, 10, &12u32.to_ne_bytes());
        assert!(
            !watch
                .datagram(&capture_notification(16, &other), |_| panic!(
                    "unknown program readback"
                ))
                .unwrap()
        );
    }

    #[test]
    fn capture_watch_rejects_identity_loss_and_unregistered_programs() {
        let mut snapshot = Snapshot::default();
        let baseline = capture_link_body(2, 1500, 1);
        snapshot.push(16, &baseline).unwrap();
        let mut watch = CaptureWatch {
            fd: route_socket(RouteWatch::None).unwrap(),
            buffer: CaptureBuffer::new(&MemoryBudget::new(RTNL_BUFFER_BYTES)).unwrap(),
            links: snapshot.links,
            programs: Vec::new(),
            invalidated: false,
            ipv4_broadcasts: [Ipv4Addr::UNSPECIFIED; MAX_BROADCASTS],
            broadcast_count: 0,
        };
        assert!(
            watch
                .datagram(
                    &capture_notification(16, &capture_link_body(2, 9000, 1)),
                    |_| Ok(crate::XdpState::default())
                )
                .is_err()
        );
        for range in [20..26, 40..44, 48..52] {
            let mut changed = baseline.clone();
            changed[range].fill(7);
            assert!(
                watch
                    .datagram(&capture_notification(16, &changed), |_| Ok(
                        crate::XdpState::default()
                    ))
                    .is_err()
            );
        }
        let mut mastered = baseline.clone();
        attribute(&mut mastered, 10, &9u32.to_ne_bytes());
        assert!(
            watch
                .datagram(&capture_notification(16, &mastered), |_| Ok(
                    crate::XdpState::default()
                ))
                .is_err()
        );
        assert!(
            watch
                .datagram(&capture_notification(17, &baseline), |_| Ok(
                    crate::XdpState::default()
                ))
                .is_err()
        );
        assert!(
            watch
                .datagram(&[0; 7], |_| Ok(crate::XdpState::default()))
                .is_err()
        );
        let owned = crate::XdpState {
            attached: 1,
            prog_id: 17,
            drv_prog_id: 17,
            ..crate::XdpState::default()
        };
        assert!(
            watch
                .datagram(&capture_notification(16, &baseline), |_| Ok(owned))
                .is_err()
        );
        watch.expect_program(2, 17);
        assert!(
            !watch
                .datagram(&capture_notification(16, &baseline), |_| Ok(owned))
                .unwrap()
        );
        let foreign = crate::XdpState {
            prog_id: 18,
            drv_prog_id: 18,
            ..owned
        };
        assert!(
            watch
                .datagram(&capture_notification(16, &baseline), |_| Ok(foreign))
                .is_err()
        );
        let (tx, rx) = std::os::unix::net::UnixDatagram::pair().unwrap();
        watch.fd = rx.into();
        tx.send(&baseline).unwrap();
        assert_eq!(
            watch.check().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            watch.check().unwrap_err().kind(),
            io::ErrorKind::Unsupported,
            "a lost watch cannot regain authority on an empty turn"
        );
    }

    #[test]
    fn capture_watch_subscribes_only_to_link_and_address_notifications() {
        let budget = MemoryBudget::new(RTNL_BUFFER_BYTES);
        let guest = std::env::var_os("HONK_CI_VM_LANE").is_some();
        let watch = if guest {
            // The guest gate runs the full constructor in an empty network namespace.
            CaptureWatch::new(&[], &budget).unwrap()
        } else {
            // Check the real subscription without admitting the host's broadcast routes.
            CaptureWatch {
                fd: route_socket(RouteWatch::LinkAndAddr).unwrap(),
                buffer: CaptureBuffer::new(&budget).unwrap(),
                links: Vec::new(),
                programs: Vec::new(),
                invalidated: false,
                ipv4_broadcasts: [Ipv4Addr::UNSPECIFIED; MAX_BROADCASTS],
                broadcast_count: 0,
            }
        };
        let mut len = size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        // SAFETY: getsockname writes into a live, fully sized, zero-initialized address.
        let address = unsafe {
            let mut addr: libc::sockaddr_nl = std::mem::zeroed();
            assert_eq!(
                libc::getsockname(
                    watch.fd.as_raw_fd(),
                    std::ptr::from_mut(&mut addr).cast(),
                    &mut len
                ),
                0
            );
            addr
        };
        assert_eq!(len as usize, size_of::<libc::sockaddr_nl>());
        assert_eq!(address.nl_groups, 0x111);
        if guest {
            eprintln!("CAPTURE_WATCH_CONSTRUCTOR_EXECUTED");
        }
    }

    #[test]
    fn capture_watch_buffer_budget_covers_overlap_and_returns_on_drop() {
        let budget = MemoryBudget::new(2 * RTNL_BUFFER_BYTES);
        let occupied = budget.reserve(1).unwrap();
        let first = CaptureBuffer::new(&budget).unwrap();
        assert_eq!(first.bytes.len(), RTNL_BUFFER_BYTES);
        assert_eq!(budget.used(), RTNL_BUFFER_BYTES + 1);

        let error = CaptureBuffer::new(&budget).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::OutOfMemory);
        assert_eq!(budget.used(), RTNL_BUFFER_BYTES + 1);

        drop(occupied);
        let replacement = CaptureBuffer::new(&budget).unwrap();
        assert_eq!(budget.used(), 2 * RTNL_BUFFER_BYTES);
        drop(first);
        assert_eq!(budget.used(), RTNL_BUFFER_BYTES);
        drop(replacement);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn gateway_checks_defaults_in_every_table_and_nexthop_member() {
        let mut snapshot = topology();
        assert!(snapshot.gateway_defaults(&[2]).is_ok());
        snapshot.routes.push(xdp_route(2, 900, 2, true, 1));
        assert!(snapshot.gateway_defaults(&[2]).is_err());
        snapshot.routes.pop();
        let mut route = xdp_route(2, 900, 0, true, 1);
        route.nexthop = Some(40);
        snapshot.routes.push(route);
        snapshot.nexthops.push(Nexthop {
            id: 40,
            output: 0,
            group: vec![41, 42],
            unsupported: false,
        });
        snapshot.nexthops.push(Nexthop {
            id: 41,
            output: 3,
            group: Vec::new(),
            unsupported: false,
        });
        snapshot.nexthops.push(Nexthop {
            id: 42,
            output: 2,
            group: Vec::new(),
            unsupported: false,
        });
        assert!(snapshot.gateway_defaults(&[2]).is_err());
        snapshot.nexthops[2].output = 3;
        assert!(snapshot.gateway_defaults(&[2]).is_ok());
        snapshot.nexthops[2].group.push(40);
        assert!(snapshot.gateway_defaults(&[2]).is_err());
    }
}
