use super::super::tests::{attribute, capture_notification, dump_message};
use super::*;

fn link_body(index: u32, mtu: u32, up: bool, arphrd: u16, name: &[u8]) -> Vec<u8> {
    let mut body = vec![0; 16];
    body[2..4].copy_from_slice(&arphrd.to_ne_bytes());
    body[4..8].copy_from_slice(&index.to_ne_bytes());
    body[8..12].copy_from_slice(&u32::from(up).to_ne_bytes());
    attribute(&mut body, 3, name);
    attribute(&mut body, 4, &mtu.to_ne_bytes());
    body
}

fn route_body(family: u8, prefix: u8) -> Vec<u8> {
    let mut body = vec![0; 12];
    body[0] = family;
    body[1] = prefix;
    body[4] = 219;
    body[7] = 1;
    body
}

const ACTIVE: AuxLinkInfo = AuxLinkInfo {
    ifindex: 7,
    mtu: 1420,
    is_l2: false,
    local_mac: [0; 6],
    up: true,
};

#[test]
fn absence_and_valid_down_differ_from_invalid_links() {
    let name = interface_name(b"aux0").unwrap();
    assert!(Snapshot::default().aux_link(name).unwrap().is_none());
    let mut snapshot = Snapshot::default();
    let mut down = link_body(7, 1420, false, libc::ARPHRD_NONE, b"aux0\0");
    attribute(
        &mut down,
        IFLA_GRO_IPV4_MAX_SIZE,
        &LEGACY_OFFLOAD_MAX_SIZE.to_ne_bytes(),
    );
    snapshot.push(libc::RTM_NEWLINK, &down).unwrap();
    let info = AuxLinkInfo::from_link(snapshot.aux_link(name).unwrap().unwrap()).unwrap();
    assert_eq!(
        info,
        AuxLinkInfo {
            up: false,
            ..ACTIVE
        }
    );
    let mut big_tcp = link_body(7, 1420, true, libc::ARPHRD_NONE, b"aux0\0");
    attribute(
        &mut big_tcp,
        IFLA_GRO_IPV4_MAX_SIZE,
        &(LEGACY_OFFLOAD_MAX_SIZE + 1).to_ne_bytes(),
    );
    for body in [
        link_body(7, 1420, false, libc::ARPHRD_ETHER, b"aux0\0"),
        link_body(7, 1279, true, libc::ARPHRD_NONE, b"aux0\0"),
        link_body(7, 65_536, true, libc::ARPHRD_NONE, b"aux0\0"),
        big_tcp,
    ] {
        let mut snapshot = Snapshot::default();
        snapshot.push(libc::RTM_NEWLINK, &body).unwrap();
        let link = snapshot.aux_link(name).unwrap().unwrap();
        assert_eq!(link.index, 7);
        assert_eq!(
            AuxLinkInfo::from_link(link).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }
    attribute(
        &mut down,
        IFLA_GRO_IPV4_MAX_SIZE,
        &LEGACY_OFFLOAD_MAX_SIZE.to_ne_bytes(),
    );
    assert_eq!(
        snapshot.push(libc::RTM_NEWLINK, &down).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn link_notifications_keep_transient_incarnation_changes() {
    let name = interface_name(b"aux0").unwrap();
    let valid = link_body(7, 1420, true, libc::ARPHRD_NONE, b"aux0\0");
    for (kind, body) in [
        (libc::RTM_DELLINK, valid.clone()),
        (
            libc::RTM_NEWLINK,
            link_body(7, 1380, true, libc::ARPHRD_NONE, b"aux0\0"),
        ),
        (
            libc::RTM_NEWLINK,
            link_body(7, 1420, false, libc::ARPHRD_NONE, b"aux0\0"),
        ),
        (
            libc::RTM_NEWLINK,
            link_body(7, 1420, true, libc::ARPHRD_NONE, b"renamed\0"),
        ),
    ] {
        let mut messages = capture_notification(kind, &body);
        messages.extend(capture_notification(libc::RTM_NEWLINK, &valid));
        let mut changes = Changes::default();
        changes
            .inspect(
                &messages,
                name,
                Some(ACTIVE),
                None,
                Default::default(),
                None,
            )
            .unwrap();
        assert!(changes.invalidated, "{kind}: {body:?}");
    }
    let mut changes = Changes::default();
    changes
        .inspect(
            &capture_notification(libc::RTM_NEWLINK, &valid),
            name,
            Some(ACTIVE),
            None,
            Default::default(),
            None,
        )
        .unwrap();
    assert!(!changes.invalidated);
    let unrelated = link_body(8, 1420, true, libc::ARPHRD_NONE, b"unrelated\0");
    changes
        .inspect(
            &capture_notification(libc::RTM_DELLINK, &unrelated),
            name,
            Some(ACTIVE),
            None,
            Default::default(),
            None,
        )
        .unwrap();
    assert!(!changes.invalidated);
    changes
        .inspect(
            &capture_notification(libc::RTM_NEWLINK, &valid),
            name,
            None,
            None,
            Default::default(),
            None,
        )
        .unwrap();
    assert!(changes.invalidated);
    let mut malformed = capture_notification(libc::RTM_NEWLINK, &valid);
    malformed.pop();
    assert_eq!(
        changes
            .inspect(
                &malformed,
                name,
                Some(ACTIVE),
                None,
                Default::default(),
                None
            )
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
}

#[test]
fn auxiliary_defaults_resolve_direct_multipath_and_named_nexthops() {
    let mut direct = route_body(2, 0);
    attribute(&mut direct, 4, &7u32.to_ne_bytes());
    let mut multi = route_body(10, 0);
    let mut member = [0; 8];
    member[..2].copy_from_slice(&8u16.to_ne_bytes());
    member[4..8].copy_from_slice(&7u32.to_ne_bytes());
    attribute(&mut multi, 9, &member);
    let mut indirect = route_body(10, 0);
    attribute(&mut indirect, 30, &23u32.to_ne_bytes());
    for route in [&direct, &multi, &indirect] {
        let mut snapshot = Snapshot::default();
        snapshot.push(libc::RTM_NEWROUTE, route).unwrap();
        let mut group = vec![0; 8];
        attribute(&mut group, 1, &23u32.to_ne_bytes());
        let mut member = [0; 8];
        member[..4].copy_from_slice(&24u32.to_ne_bytes());
        attribute(&mut group, 2, &member);
        snapshot.push(RTM_NEWNEXTHOP, &group).unwrap();
        let mut next = vec![0; 8];
        attribute(&mut next, 1, &24u32.to_ne_bytes());
        attribute(&mut next, 5, &7u32.to_ne_bytes());
        snapshot.push(RTM_NEWNEXTHOP, &next).unwrap();
        assert!(snapshot.check_aux_defaults(7).is_err());
        snapshot.check_aux_defaults(8).unwrap();
    }
    let name = interface_name(b"aux0").unwrap();
    let mut changes = Changes::default();
    changes
        .inspect(
            &capture_notification(libc::RTM_NEWROUTE, &indirect),
            name,
            Some(ACTIVE),
            None,
            Default::default(),
            None,
        )
        .unwrap();
    assert!(changes.recheck);
    changes
        .inspect(
            &capture_notification(libc::RTM_DELROUTE, &direct),
            name,
            Some(ACTIVE),
            None,
            Default::default(),
            None,
        )
        .unwrap();
    assert!(changes.invalidated);
}

#[test]
fn legacy_ingress_notifications_distinguish_shared_blocks_and_egress() {
    let name = interface_name(b"aux0").unwrap();
    let observed = ObservedAuxLink {
        selector: LinkNotificationSelector {
            index: Some(7),
            ingress: Some(LegacyIngress {
                index: 7,
                parent: TC_H_CLSACT_INGRESS,
                shared_block: Some(42),
            }),
            ..LinkNotificationSelector::default()
        },
        ..ObservedAuxLink::default()
    };
    for (ifindex, parent, invalidated) in [
        (8, TC_H_CLSACT_INGRESS, false),
        (7, 0xffff_fff3, false),
        (7, TC_H_CLSACT_INGRESS, true),
        (TCM_IFINDEX_MAGIC_BLOCK, 41, false),
        (TCM_IFINDEX_MAGIC_BLOCK, 42, true),
    ] {
        let body = TcTarget { ifindex, parent }.body();
        for previous in [None, Some(ACTIVE)] {
            let mut changes = Changes::default();
            changes
                .inspect(
                    &capture_notification(libc::RTM_DELTFILTER, &body),
                    name,
                    previous,
                    None,
                    observed.clone(),
                    None,
                )
                .unwrap();
            assert_eq!(changes.invalidated, invalidated);
        }
    }
}

#[test]
fn rejected_default_guard_wakes_on_route_replacement_and_nexthop_change() {
    let name = interface_name(b"aux0").unwrap();
    let observed = ObservedAuxLink {
        selector: LinkNotificationSelector {
            index: Some(7),
            default_refused: true,
            ..LinkNotificationSelector::default()
        },
        ..ObservedAuxLink::default()
    };
    let mut replacement = route_body(2, 0);
    attribute(&mut replacement, 4, &8u32.to_ne_bytes());
    let mut nexthop = vec![0; 8];
    attribute(&mut nexthop, 1, &42u32.to_ne_bytes());
    attribute(&mut nexthop, 5, &8u32.to_ne_bytes());
    for (kind, body) in [(libc::RTM_NEWROUTE, replacement), (RTM_NEWNEXTHOP, nexthop)] {
        let event = capture_notification(kind, &body);
        let mut changes = Changes::default();
        changes
            .inspect(&event, name, None, None, Default::default(), None)
            .unwrap();
        assert!(!changes.invalidated);
        changes
            .inspect(&event, name, None, None, observed.clone(), None)
            .unwrap();
        assert!(changes.invalidated);
    }
}

#[test]
fn outer_read_preserves_admission_on_refusal_or_interruption() {
    let mut state = WatchState {
        buffer: CaptureBuffer::new(&MemoryBudget::new(RTNL_BUFFER_BYTES)).unwrap(),
        observed: ObservedAuxLink::default(),
        broadcasts: None,
        refused_selector: None,
        pending_recheck: true,
        pending_broadcasts_dirty: true,
    };
    use TopologyDrain::{Drained, More};
    let changes = state
        .accumulate(Drained(Changes::default()))
        .continue_value()
        .unwrap();
    assert!(changes.recheck && changes.broadcasts_dirty);
    assert!(!state.pending_recheck && !state.pending_broadcasts_dirty);
    let burst = || {
        More(Changes {
            recheck: true,
            broadcasts_dirty: true,
            ..Default::default()
        })
    };
    assert!(matches!(
        state.accumulate(burst()),
        Break(HostLinkChange::Unchanged)
    ));
    assert!(state.pending_recheck && state.pending_broadcasts_dirty);
    assert!(matches!(
        state.accumulate(More(Changes {
            invalidated: true,
            ..Default::default()
        })),
        Break(HostLinkChange::Rebind)
    ));
    assert!(!state.pending_recheck && !state.pending_broadcasts_dirty);
    assert!(state.accumulate(burst()).is_break());
    let name = interface_name(b"aux0").unwrap();
    let mut broadcasts = ([Ipv4Addr::UNSPECIFIED; MAX_BROADCASTS], 1);
    broadcasts.0[0] = Ipv4Addr::new(192, 0, 2, 255);
    let admitted = OuterRead {
        selector: LinkNotificationSelector {
            index: Some(ACTIVE.ifindex),
            ..LinkNotificationSelector::default()
        },
        host_lower: None,
        broadcasts: Some(broadcasts),
        info: Ok(Some(ACTIVE)),
    };
    assert_eq!(state.record_outer(Ok(admitted)).unwrap(), Some(ACTIVE));
    assert!(!state.pending_recheck && !state.pending_broadcasts_dirty);

    for default_refused in [true, false] {
        let refused = OuterRead {
            selector: LinkNotificationSelector {
                index: Some(9),
                default_refused,
                broadcasts_refused: !default_refused,
                ..LinkNotificationSelector::default()
            },
            host_lower: None,
            broadcasts: None,
            info: Err(unsupported("refused auxiliary topology")),
        };
        assert_eq!(
            state.record_outer(Ok(refused)).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );

        let done = dump_message(2, 3, NLM_F_DUMP_INTR, &[0; 4]);
        let interrupted = with_topology_dump_socket(
            Some(42),
            Instant::now() + Duration::from_secs(10),
            &mut state.buffer.bytes,
            || Ok((std::fs::File::open("/dev/null")?.into(), 42)),
            |_| {
                let candidate = OuterRead {
                    selector: LinkNotificationSelector {
                        index: Some(10),
                        ..LinkNotificationSelector::default()
                    },
                    host_lower: None,
                    broadcasts: None,
                    info: Ok(None),
                };
                dump_datagram(&done, 2, libc::RTM_GETROUTE, |_, _| unreachable!())?;
                Ok(candidate)
            },
        );
        assert_eq!(
            state.record_outer(interrupted).unwrap_err().to_string(),
            DUMP_INTERRUPTED
        );
        assert_eq!(state.observed.selector.index, Some(ACTIVE.ifindex));
        assert_eq!(state.broadcasts, Some(broadcasts));

        let mut route = if default_refused {
            route_body(2, 0)
        } else {
            let mut route = route_body(2, 32);
            route[4] = 255;
            attribute(&mut route, 1, &[198, 51, 100, 255]);
            route
        };
        attribute(&mut route, 4, &8u32.to_ne_bytes());
        let event = capture_notification(libc::RTM_NEWROUTE, &route);
        for previous in [Some(ACTIVE), None] {
            let (observed, inventory) = state.notification_context(previous);
            let mut changes = Changes::default();
            changes
                .inspect(&event, name, previous, None, observed, inventory)
                .unwrap();
            assert_eq!(changes.invalidated, previous.is_none() && default_refused);
            assert_eq!(
                changes.broadcasts_dirty,
                previous.is_none() && !default_refused
            );
        }
    }
}

#[test]
fn broadcast_notifications_refresh_only_the_local_ipv4_inventory() {
    let name = interface_name(b"aux0").unwrap();
    let address = Ipv4Addr::new(192, 0, 2, 255);
    let mut route = route_body(2, 32);
    route[4] = 255;
    route[7] = 3;
    attribute(&mut route, 1, &address.octets());
    attribute(&mut route, 4, &9u32.to_ne_bytes());
    let mut snapshot = Snapshot::default();
    let before = snapshot.ipv4_broadcasts().unwrap();
    snapshot.push(libc::RTM_NEWROUTE, &route).unwrap();
    let after = snapshot.ipv4_broadcasts().unwrap();
    assert_eq!(&after.0[..after.1], &[address]);

    for (kind, current) in [(libc::RTM_NEWROUTE, before), (libc::RTM_DELROUTE, after)] {
        let mut changes = Changes::default();
        changes
            .inspect(
                &capture_notification(kind, &route),
                name,
                Some(ACTIVE),
                None,
                ObservedAuxLink::default(),
                Some(&current),
            )
            .unwrap();
        assert!(changes.broadcasts_dirty);
        assert!(!changes.recheck && !changes.invalidated);
    }

    route[4] = 254;
    let mut changes = Changes::default();
    changes
        .inspect(
            &capture_notification(libc::RTM_NEWROUTE, &route),
            name,
            Some(ACTIVE),
            None,
            ObservedAuxLink::default(),
            Some(&after),
        )
        .unwrap();
    assert!(!changes.broadcasts_dirty);
}

#[test]
fn host_admission_uses_link_geometry_and_preserves_l3_lan_refusals() {
    let mac = [0x02, 1, 2, 3, 4, 5];
    for (type_, kind, address, admitted) in [
        (libc::ARPHRD_ETHER, "", Some(mac), true),
        (libc::ARPHRD_ETHER, "vlan", Some(mac), true),
        (libc::ARPHRD_ETHER, "bridge", Some(mac), true),
        (libc::ARPHRD_NONE, "tun", None, true),
        (libc::ARPHRD_NONE, "wireguard", None, true),
        (libc::ARPHRD_NONE, "bareudp", None, false),
        (libc::ARPHRD_NONE, "wireguard", Some(mac), false),
        (libc::ARPHRD_ETHER, "veth", None, false),
        (libc::ARPHRD_ETHER, "veth", Some([0xff; 6]), false),
        (libc::ARPHRD_ETHER, "gretap", Some(mac), false),
        (libc::ARPHRD_PPP, "tun", None, false),
        (libc::ARPHRD_IPGRE, "gre", None, false),
        (ARPHRD_IP6GRE, "ip6gre", None, false),
    ] {
        let mut body = link_body(7, 1420, true, type_, b"wg-wan\0");
        if !kind.is_empty() {
            let mut info = Vec::new();
            attribute(&mut info, 1, format!("{kind}\0").as_bytes());
            attribute(&mut body, 18, &info);
        }
        if kind == "vlan" {
            attribute(&mut body, 5, &12u32.to_ne_bytes());
        }
        if let Some(mac) = address {
            attribute(&mut body, 1, &mac);
        }
        let mut snapshot = Snapshot::default();
        snapshot.push(libc::RTM_NEWLINK, &body).unwrap();
        let link = &snapshot.links[0];
        assert_eq!(
            AuxLinkInfo::from_host_link(link).is_ok(),
            admitted,
            "{type_} {kind}"
        );
        if type_ == libc::ARPHRD_ETHER {
            assert!(AuxLinkInfo::from_link(link).is_err());
            attribute(
                &mut body,
                IFLA_GRO_IPV4_MAX_SIZE,
                &(LEGACY_OFFLOAD_MAX_SIZE + 1).to_ne_bytes(),
            );
            snapshot.push(libc::RTM_NEWLINK, &body).unwrap();
            assert!(AuxLinkInfo::from_host_link(&snapshot.links[1]).is_err());
        }
    }
}

fn host_link_body(arphrd: u16, kind: &[u8], flags: i32, mtu: u32) -> Vec<u8> {
    let mut body = link_body(7, mtu, true, arphrd, b"ppp0\0");
    body[8..12].copy_from_slice(&flags.to_ne_bytes());
    if !kind.is_empty() {
        let mut info = Vec::new();
        attribute(&mut info, 1, kind);
        attribute(&mut body, 18, &info);
    }
    body
}

const P2P_UP_FLAGS: i32 = libc::IFF_UP | libc::IFF_POINTOPOINT;

fn decoded_link(body: &[u8]) -> Link {
    let mut snapshot = Snapshot::default();
    snapshot.push(libc::RTM_NEWLINK, body).unwrap();
    snapshot.links.pop().unwrap()
}

#[test]
fn auxiliary_ethernet_error_names_the_required_link_type() {
    let mut body = link_body(7, 1500, true, libc::ARPHRD_ETHER, b"eth0\0");
    attribute(&mut body, 1, &[2, 1, 2, 3, 4, 5]);
    let error = AuxLinkInfo::from_link(&decoded_link(&body))
        .unwrap_err()
        .to_string();
    assert_eq!(
        error,
        "auxiliary L3 LAN requires an ARPHRD_NONE IP link, not Ethernet"
    );
    assert!(!error.contains("l3_lan"));
}

#[test]
fn rawip_host_address_does_not_choose_the_return_header() {
    for address in [
        None,
        Some(&[][..]),
        Some(&[2, 1, 2, 3, 4, 5]),
        Some(&[0; 4]),
        Some(&[0; 8]),
    ] {
        let mut body = host_link_body(
            ARPHRD_RAWIP,
            b"tun\0",
            libc::IFF_UP | libc::IFF_BROADCAST,
            1500,
        );
        if let Some(address) = address {
            attribute(&mut body, libc::IFLA_ADDRESS, address);
        }
        let link = decoded_link(&body);
        assert!(AuxLinkInfo::from_link(&link).is_err());
        let result = AuxLinkInfo::from_host_link(&link);
        if matches!(address.map(<[u8]>::len), None | Some(0 | 6)) {
            let info = result.unwrap();
            assert_eq!((info.is_l2, info.local_mac), (false, [0; 6]));
            assert_eq!(
                HostLower::new(&link, None).framing(),
                HostFraming::RawIpProbe
            );
        } else {
            assert!(result.is_err(), "RAWIP address {address:?}");
        }
    }
}

#[test]
fn rawip_host_rejects_big_tcp_and_invalid_geometry() {
    for kind in [
        libc::IFLA_GSO_MAX_SIZE,
        libc::IFLA_GRO_MAX_SIZE,
        IFLA_GSO_IPV4_MAX_SIZE,
        IFLA_GRO_IPV4_MAX_SIZE,
    ] {
        let mut body = link_body(7, 1500, true, ARPHRD_RAWIP, b"raw0\0");
        attribute(&mut body, kind, &65_537u32.to_ne_bytes());
        assert!(
            AuxLinkInfo::from_host_link(&decoded_link(&body)).is_err(),
            "BIG TCP {kind}"
        );
    }
    for (flags, mtu) in [
        (P2P_UP_FLAGS, 1279),
        (P2P_UP_FLAGS, 65536),
        (libc::IFF_UP | libc::IFF_LOOPBACK, 1500),
    ] {
        let link = decoded_link(&host_link_body(ARPHRD_RAWIP, b"tun\0", flags, mtu));
        assert!(AuxLinkInfo::from_host_link(&link).is_err());
    }
    let mut body = link_body(7, 1500, true, ARPHRD_RAWIP, b"raw0\0");
    attribute(&mut body, libc::IFLA_LINK, &8u32.to_ne_bytes());
    let mut snapshot = Snapshot::default();
    snapshot.push(libc::RTM_NEWLINK, &body).unwrap();
    assert!(snapshot.check_host_overlap(7, &[], &[]).is_err());
    snapshot
        .push(
            libc::RTM_NEWLINK,
            &link_body(8, 1500, true, libc::ARPHRD_ETHER, b"lan0\0"),
        )
        .unwrap();
    assert!(
        snapshot
            .check_host_overlap(7, &[interface_name(b"lan0").unwrap()], &[])
            .is_err()
    );
    snapshot.check_host_overlap(7, &[], &[]).unwrap();
    attribute(&mut body, libc::IFLA_LINK_NETNSID, &0u32.to_ne_bytes());
    assert!(AuxLinkInfo::from_host_link(&decoded_link(&body)).is_err());
}

#[test]
fn ppp_host_admits_bare_ip_and_rebinds_on_geometry_changes() {
    let link = decoded_link(&host_link_body(
        libc::ARPHRD_PPP,
        b"ppp\0",
        P2P_UP_FLAGS,
        1492,
    ));
    let info = AuxLinkInfo::from_host_link(&link).unwrap();
    assert_eq!(
        info,
        AuxLinkInfo {
            mtu: 1492,
            ..ACTIVE
        }
    );
    assert_eq!(
        AuxLinkInfo::from_link(&link).unwrap_err().kind(),
        io::ErrorKind::Unsupported
    );
    for new in [
        AuxLinkInfo { mtu: 1280, ..info },
        AuxLinkInfo { up: false, ..info },
        AuxLinkInfo { ifindex: 8, ..info },
    ] {
        assert_eq!(
            HostLinkChange::compare(info, new, true, false),
            HostLinkChange::Rebind
        );
    }
}

#[test]
fn ppp_host_refuses_hardware_addresses() {
    for address in [[0; 6], [2, 0, 0, 0, 0, 1]] {
        let mut body = host_link_body(libc::ARPHRD_PPP, b"ppp\0", P2P_UP_FLAGS, 1492);
        attribute(&mut body, libc::IFLA_ADDRESS, &address);
        assert_eq!(
            AuxLinkInfo::from_host_link(&decoded_link(&body))
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
    }
}

#[test]
fn ppp_host_refuses_big_tcp() {
    for kind in [
        libc::IFLA_GSO_MAX_SIZE,
        libc::IFLA_GRO_MAX_SIZE,
        IFLA_GSO_IPV4_MAX_SIZE,
        IFLA_GRO_IPV4_MAX_SIZE,
    ] {
        let mut body = host_link_body(libc::ARPHRD_PPP, b"ppp\0", P2P_UP_FLAGS, 1492);
        attribute(
            &mut body,
            kind,
            &(LEGACY_OFFLOAD_MAX_SIZE + 1).to_ne_bytes(),
        );
        assert_eq!(
            AuxLinkInfo::from_host_link(&decoded_link(&body))
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
    }
}

#[test]
fn ppp_host_requires_point_to_point_framing_and_a_local_self_parent() {
    let ppp = |kind: &[u8], flags, mtu| host_link_body(libc::ARPHRD_PPP, kind, flags, mtu);
    let refused = |body: &[u8]| AuxLinkInfo::from_host_link(&decoded_link(body)).unwrap_err();
    for body in [
        ppp(b"", P2P_UP_FLAGS, 1492),
        ppp(b"tun\0", P2P_UP_FLAGS, 1492),
        host_link_body(libc::ARPHRD_NONE, b"ppp\0", P2P_UP_FLAGS, 1492),
        ppp(b"ppp\0", libc::IFF_UP, 1492),
        ppp(b"ppp\0", P2P_UP_FLAGS | libc::IFF_BROADCAST, 1492),
        ppp(b"ppp\0", P2P_UP_FLAGS, 1279),
        ppp(b"ppp\0", P2P_UP_FLAGS, 65536),
    ] {
        assert_eq!(refused(&body).kind(), io::ErrorKind::Unsupported);
    }
    for (attr, value) in [(libc::IFLA_LINK, 8u32), (libc::IFLA_LINK_NETNSID, 0)] {
        let mut body = ppp(b"ppp\0", P2P_UP_FLAGS, 1492);
        attribute(&mut body, attr, &value.to_ne_bytes());
        assert_eq!(refused(&body).kind(), io::ErrorKind::Unsupported);
    }
    for body in [
        ppp(b"ppp\0", P2P_UP_FLAGS | libc::IFF_LOOPBACK, 1492),
        host_link_body(libc::ARPHRD_IPGRE, b"gre\0", P2P_UP_FLAGS, 1492),
        host_link_body(ARPHRD_IP6GRE, b"ip6gre\0", P2P_UP_FLAGS, 1492),
    ] {
        assert_eq!(refused(&body).kind(), io::ErrorKind::Unsupported);
    }
}

const FIXED_TUNNELS: [(u16, &[u8]); 4] = [
    (libc::ARPHRD_TUNNEL, b"ipip\0"),
    (libc::ARPHRD_TUNNEL6, b"ip6tnl\0"),
    (libc::ARPHRD_SIT, b"sit\0"),
    (libc::ARPHRD_IPGRE, b"gre\0"),
];

fn tunnel_body((arphrd, kind): (u16, &[u8]), case: &str) -> Vec<u8> {
    let mut body = link_body(7, 1420, true, arphrd, b"outer\0");
    let flags = match case {
        "multipoint" => libc::IFF_UP,
        "broadcast" => P2P_UP_FLAGS | libc::IFF_BROADCAST,
        _ => P2P_UP_FLAGS,
    };
    body[8..12].copy_from_slice(&flags.to_ne_bytes());
    let six = arphrd == libc::ARPHRD_TUNNEL6;
    let mut local = if six {
        vec![0xfd; 16]
    } else {
        vec![10, 1, 2, 1]
    };
    let mut remote = local.clone();
    if case == "new-local" {
        local[1] += 1;
    }
    *remote.last_mut().unwrap() = if case == "new-remote" { 3 } else { 2 };
    match case {
        "multicast" => remote[0] = if six { 255 } else { 224 },
        "wildcard" => remote.fill(0),
        _ => (),
    };
    attribute(
        &mut body,
        1,
        if case == "address-length" {
            &local[..2]
        } else {
            &local
        },
    );
    let carrier = match case {
        "zero" => 0u32,
        "self" => 7,
        "new-lower" | "new-nested-lower" => 12,
        _ => 11,
    };
    if !matches!(case, "missing-lower" | "nested-only" | "new-nested-lower") {
        attribute(&mut body, 5, &carrier.to_ne_bytes());
    }
    if case == "foreign" {
        attribute(&mut body, libc::IFLA_LINK_NETNSID, &0u32.to_ne_bytes());
    }
    let mut data = Vec::new();
    if !matches!(case, "missing-lower" | "top-only") {
        attribute(
            &mut data,
            1,
            &(if case == "conflict" { 19 } else { carrier }).to_ne_bytes(),
        );
    }
    let (l, r, md) = if arphrd == libc::ARPHRD_IPGRE {
        (6, 7, 18)
    } else {
        (2, 3, 19)
    };
    attribute(&mut data, l, &local);
    if case != "missing-remote" {
        attribute(&mut data, r, &remote);
    }
    if arphrd == libc::ARPHRD_IPGRE {
        attribute(&mut data, 2, &0x2000u16.to_be_bytes()); // GRE_KEY
        attribute(
            &mut data,
            4,
            &(100 + u32::from(case == "new-gre-key")).to_be_bytes(),
        );
    } else if six {
        attribute(&mut data, 9, &[if case == "new-protocol" { 41 } else { 4 }]);
    }
    if case == "metadata" {
        attribute(&mut data, md, &[]);
    }
    if case == "new-mode" {
        attribute(&mut data, if l == 6 { 8 } else { 4 }, &[42]);
    }
    if case == "isatap" {
        attribute(&mut data, 8, &1u16.to_be_bytes());
    }
    if case == "6rd" {
        attribute(&mut data, 13, &24u16.to_ne_bytes());
    }
    let encap = if arphrd == libc::ARPHRD_IPGRE { 14 } else { 15 };
    match case {
        "encap-none" => attribute(&mut data, encap, &0u16.to_ne_bytes()),
        "fou" => attribute(&mut data, encap, &1u16.to_ne_bytes()),
        "gue" => attribute(&mut data, encap, &2u16.to_ne_bytes()),
        "bad-encap" => attribute(&mut data, encap, &[0]),
        _ => (),
    }
    if matches!(case, "at-limit" | "over-limit") {
        let padding = MAX_TUNNEL_IDENTITY + 4 * usize::from(case == "over-limit") - data.len() - 4;
        attribute(&mut data, 42, &vec![0xa5; padding]);
    }
    let mut info = Vec::new();
    attribute(&mut info, 1, kind);
    attribute(&mut info, 2, &data);
    attribute(&mut body, 18, &info);
    body
}

#[test]
fn fixed_tunnel_host_requires_native_encapsulation() {
    for shape in FIXED_TUNNELS {
        for (case, allowed) in [
            ("ordinary", true),
            ("encap-none", true),
            ("fou", false),
            ("gue", false),
            ("bad-encap", false),
        ] {
            let link = decoded_link(&tunnel_body(shape, case));
            assert_eq!(
                AuxLinkInfo::from_host_link(&link).is_ok(),
                allowed,
                "{shape:?} {case}"
            );
        }
    }
}

#[test]
fn fixed_tunnel_host_requires_unicast_endpoints_and_local_carrier() {
    for shape in FIXED_TUNNELS {
        for case in [
            "ordinary",
            "top-only",
            "nested-only",
            "address-length",
            "multipoint",
            "broadcast",
            "metadata",
            "missing-remote",
            "multicast",
            "wildcard",
            "zero",
            "self",
            "missing-lower",
            "conflict",
            "foreign",
        ] {
            let link = decoded_link(&tunnel_body(shape, case));
            let result = AuxLinkInfo::from_host_link(&link);
            if matches!(case, "ordinary" | "top-only" | "nested-only") {
                assert_eq!(result.unwrap(), ACTIVE);
                assert_eq!(HostLower::new(&link, None).framing(), HostFraming::BareIp);
                assert_eq!(link.host_carrier(), Some(11));
                assert_eq!(
                    link.parent,
                    if case == "nested-only" {
                        link.index
                    } else {
                        11
                    },
                    "physical IFLA_LINK"
                );
            } else {
                assert!(result.is_err(), "{shape:?} {case}");
            }
            assert!(AuxLinkInfo::from_link(&link).is_err());
        }
        for attr in [
            libc::IFLA_GSO_MAX_SIZE,
            libc::IFLA_GRO_MAX_SIZE,
            IFLA_GSO_IPV4_MAX_SIZE,
            IFLA_GRO_IPV4_MAX_SIZE,
        ] {
            let mut body = tunnel_body(shape, "ordinary");
            attribute(&mut body, attr, &65_537u32.to_ne_bytes());
            assert!(
                AuxLinkInfo::from_host_link(&decoded_link(&body)).is_err(),
                "{shape:?} BIG TCP {attr}"
            );
        }
    }
    for case in ["isatap", "6rd"] {
        assert!(
            AuxLinkInfo::from_host_link(&decoded_link(&tunnel_body(FIXED_TUNNELS[2], case)))
                .is_err()
        );
    }
}

#[test]
fn fixed_tunnel_host_overlap_and_in_place_identity_changes_retire() {
    let name = interface_name(b"outer").unwrap();
    for (shape, initial) in FIXED_TUNNELS
        .into_iter()
        .flat_map(|shape| [(shape, "ordinary"), (shape, "nested-only")])
    {
        let mut snapshot = Snapshot {
            tunnel_identity_target: Some(name),
            ..Snapshot::default()
        };
        snapshot
            .push(libc::RTM_NEWLINK, &tunnel_body(shape, initial))
            .unwrap();
        let observed = ObservedAuxLink {
            host: true,
            host_lower: Some(HostLower::new(
                &snapshot.links[0],
                snapshot.tunnel_identity.clone(),
            )),
            ..Default::default()
        };
        assert!(snapshot.check_host_overlap(7, &[], &[]).is_err());
        snapshot
            .push(
                libc::RTM_NEWLINK,
                &link_body(11, 1500, true, libc::ARPHRD_ETHER, b"carrier\0"),
            )
            .unwrap();
        snapshot.check_host_overlap(7, &[], &[]).unwrap();
        let carrier = interface_name(b"carrier").unwrap();
        assert!(snapshot.check_host_overlap(7, &[], &[carrier]).is_err());
        assert!(snapshot.check_host_overlap(11, &[], &[name]).is_err());
        assert!(
            snapshot
                .check_host_overlap(7, &[interface_name(b"carrier").unwrap()], &[])
                .is_err()
        );
        let cases: &[&str] = if initial == "nested-only" {
            &["nested-only", "new-nested-lower"]
        } else {
            &[
                "ordinary",
                "new-local",
                "new-remote",
                "new-lower",
                "new-mode",
            ]
        };
        let extra = match (initial, shape.0) {
            ("ordinary", libc::ARPHRD_IPGRE) => Some("new-gre-key"),
            ("ordinary", libc::ARPHRD_TUNNEL6) => Some("new-protocol"),
            _ => None,
        };
        for case in cases.iter().copied().chain(extra) {
            let body = tunnel_body(shape, case);
            if case == "new-local" {
                let before = snapshot.links[0].tunnel.unwrap();
                let after = decoded_link(&body).tunnel.unwrap();
                assert_ne!(before.local, after.local);
                assert_eq!(before.remote, after.remote);
            }
            let event = capture_notification(libc::RTM_NEWLINK, &body);
            let mut changes = Changes::default();
            changes
                .inspect(&event, name, Some(ACTIVE), None, observed.clone(), None)
                .unwrap();
            assert_eq!(
                changes.invalidated,
                case != initial,
                "{shape:?} {initial} → {case}"
            );
        }
    }
}

#[test]
fn fixed_tunnel_rejects_a_directed_broadcast_at_either_endpoint() {
    for (destination, refused) in [
        ([10, 1, 2, 1], true),
        ([10, 1, 2, 2], true),
        ([10, 1, 2, 255], false),
    ] {
        let mut snapshot = Snapshot::default();
        snapshot
            .push(
                libc::RTM_NEWLINK,
                &tunnel_body(FIXED_TUNNELS[0], "ordinary"),
            )
            .unwrap();
        let mut route = route_body(2, 32);
        route[4] = 255;
        route[7] = 3;
        attribute(&mut route, 1, &destination);
        attribute(&mut route, 4, &11u32.to_ne_bytes());
        snapshot.push(libc::RTM_NEWROUTE, &route).unwrap();
        let result = snapshot.auxiliary_broadcasts(snapshot.links[0].tunnel);
        if refused {
            let error = result.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Unsupported);
            assert_eq!(
                error.to_string(),
                "Host tunnel endpoint is a directed broadcast"
            );
        } else {
            let (addresses, n) = result.unwrap();
            assert_eq!(&addresses[..n], &[Ipv4Addr::from(destination)]);
        }
    }
}

#[test]
fn intermediate_tunnel_never_becomes_a_leaf_on_missing_attributes() {
    for shape in FIXED_TUNNELS.into_iter().chain([
        (ARPHRD_IP6GRE, &b"ip6gre\0"[..]),
        (libc::ARPHRD_ETHER, b"gretap\0"),
        (libc::ARPHRD_ETHER, b"ip6gretap\0"),
        (libc::ARPHRD_ETHER, b"erspan\0"),
        (libc::ARPHRD_ETHER, b"ip6erspan\0"),
        (libc::ARPHRD_TUNNEL, b"vti\0"),
        (libc::ARPHRD_TUNNEL6, b"vti6\0"),
        (libc::ARPHRD_TUNNEL, b""),
    ]) {
        for has_data in [false, true] {
            let mut snapshot = Snapshot::default();
            snapshot
                .push(
                    libc::RTM_NEWLINK,
                    &tunnel_body(FIXED_TUNNELS[0], "ordinary"),
                )
                .unwrap();
            let mut middle = link_body(11, 1420, true, shape.0, b"middle\0");
            let mut info = Vec::new();
            if !shape.1.is_empty() {
                attribute(&mut info, 1, shape.1);
            }
            if has_data {
                attribute(&mut info, 2, &[]);
            }
            attribute(&mut middle, 18, &info);
            snapshot.push(libc::RTM_NEWLINK, &middle).unwrap();
            assert_eq!(
                snapshot.links[1].host_carrier(),
                Some(0),
                "{shape:?} data={has_data}"
            );
            assert!(snapshot.check_host_overlap(7, &[], &[]).is_err());
        }
    }
}

#[test]
fn host_carrier_requires_a_verifiable_leaf_without_restricting_top_level_hosts() {
    for (name, kind, arphrd, flags, top) in [
        ("vxlan0", "vxlan", libc::ARPHRD_ETHER, 1, false),
        ("gn0", "geneve", libc::ARPHRD_ETHER, 1, false),
        ("wg0", "wireguard", libc::ARPHRD_NONE, 1, true),
        ("ppp0", "ppp", libc::ARPHRD_PPP, P2P_UP_FLAGS, true),
        ("tun0", "tun", libc::ARPHRD_NONE, 1, true),
        ("honk-host-0", "tun", libc::ARPHRD_NONE, 1, true),
        ("honk-l3-0", "tun", libc::ARPHRD_NONE, 1, true),
        ("ovpn0", "ovpn", libc::ARPHRD_NONE, 1, true),
        ("xfrm0", "xfrm", libc::ARPHRD_NONE, 1, true),
        ("bare0", "bareudp", libc::ARPHRD_NONE, 1, false),
        (
            "lo",
            "",
            libc::ARPHRD_LOOPBACK,
            libc::IFF_UP | libc::IFF_LOOPBACK,
            false,
        ),
    ] {
        let mut snapshot = Snapshot::default();
        snapshot
            .push(
                libc::RTM_NEWLINK,
                &tunnel_body(FIXED_TUNNELS[0], "ordinary"),
            )
            .unwrap();
        let mut middle = link_body(11, 1500, true, arphrd, format!("{name}\0").as_bytes());
        middle[8..12].copy_from_slice(&flags.to_ne_bytes());
        if !kind.is_empty() {
            let mut info = Vec::new();
            attribute(&mut info, 1, format!("{kind}\0").as_bytes());
            attribute(&mut middle, 18, &info);
        }
        snapshot.push(libc::RTM_NEWLINK, &middle).unwrap();
        assert!(
            snapshot.check_host_overlap(7, &[], &[]).is_err(),
            "unverified carrier {name}"
        );
        let captured = interface_name(name.as_bytes()).unwrap();
        assert_eq!(
            snapshot
                .check_host_overlap(7, &[captured], &[])
                .unwrap_err()
                .to_string(),
            "Host egress overlaps physical or auxiliary capture through a master or VLAN"
        );
        assert_eq!(
            snapshot
                .check_host_overlap(11, &[], &[])
                .and_then(|()| AuxLinkInfo::from_host_link(&snapshot.links[1]))
                .is_ok(),
            top,
            "top-level {name}"
        );
    }
}

#[test]
fn host_checks_intermediate_carriers_without_following_veth_peers() {
    let capture = [interface_name(b"lan0").unwrap()];
    let unknown = "Host egress carrier has an unverifiable lower device";
    let overlap = "Host egress overlaps physical or auxiliary capture through a master or VLAN";
    for (kind, nested, parent, foreign, expected) in [
        ("ip6gre", Some(19u32), None, false, Some(overlap)),
        ("ip6gre", Some(20), None, false, Some(unknown)),
        ("ip6gre", Some(19), None, true, Some(unknown)),
        ("dummy", None, Some(19u32), false, Some(unknown)),
        ("veth", None, Some(19), true, None),
    ] {
        let mut snapshot = Snapshot::default();
        snapshot
            .push(
                libc::RTM_NEWLINK,
                &tunnel_body(FIXED_TUNNELS[0], "ordinary"),
            )
            .unwrap();
        let mut middle = link_body(
            11,
            1500,
            true,
            if kind == "ip6gre" {
                ARPHRD_IP6GRE
            } else {
                libc::ARPHRD_ETHER
            },
            b"middle\0",
        );
        let mut info = Vec::new();
        attribute(&mut info, 1, format!("{kind}\0").as_bytes());
        if let Some(lower) = nested {
            let mut data = Vec::new();
            attribute(&mut data, 1, &lower.to_ne_bytes());
            attribute(&mut info, 2, &data);
        }
        attribute(&mut middle, 18, &info);
        if let Some(parent) = parent {
            attribute(&mut middle, 5, &parent.to_ne_bytes());
        }
        if foreign {
            attribute(&mut middle, libc::IFLA_LINK_NETNSID, &0u32.to_ne_bytes());
        }
        snapshot.push(libc::RTM_NEWLINK, &middle).unwrap();
        snapshot
            .push(
                libc::RTM_NEWLINK,
                &link_body(19, 1500, true, libc::ARPHRD_NONE, b"lan0\0"),
            )
            .unwrap();
        assert_eq!(
            AuxLinkInfo::from_link(&snapshot.links[2]).unwrap().ifindex,
            19
        );
        for (roots, want) in [
            (&capture[..], expected),
            (&[][..], expected.filter(|e| *e == unknown)),
        ] {
            let refusal = snapshot
                .check_host_overlap(7, roots, &[])
                .err()
                .map(|e| e.to_string());
            assert_eq!(
                refusal.as_deref(),
                want,
                "{kind} {nested:?} {parent:?} {foreign}"
            );
        }
    }
}

#[test]
fn only_the_selected_host_retains_a_bounded_tunnel_identity() {
    let outer = interface_name(b"outer").unwrap();
    for target in [None, Some(interface_name(b"other").unwrap()), Some(outer)] {
        for case in ["at-limit", "over-limit"] {
            let mut snapshot = Snapshot {
                tunnel_identity_target: target,
                ..Snapshot::default()
            };
            let result = snapshot.push(libc::RTM_NEWLINK, &tunnel_body(FIXED_TUNNELS[0], case));
            if target == Some(outer) && case == "over-limit" {
                let error = result.unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::Unsupported);
                assert_eq!(
                    error.to_string(),
                    "Host tunnel identity exceeds bounded capacity"
                );
                assert!(snapshot.tunnel_identity.is_none());
            } else {
                result.unwrap();
                assert_eq!(snapshot.links[0].host_carrier(), Some(11));
                assert_eq!(
                    snapshot.tunnel_identity.as_deref().map(<[u8]>::len),
                    (target == Some(outer)).then_some(MAX_TUNNEL_IDENTITY)
                );
            }
        }
    }
    let budget =
        MemoryBudget::new(size_of::<HostCaptures>() + 2 * size_of::<usize>() + MAX_TUNNEL_IDENTITY);
    let refused = AuxLinkWatch::new_host(&budget, std::iter::empty(), std::iter::empty())
        .err()
        .unwrap();
    assert_eq!(refused.to_string(), "Host tunnel identity capacity");
    assert_eq!(budget.used(), 0);
}

#[test]
fn host_overlap_walks_master_and_vlan_edges_but_never_veth_peers() {
    let mut snapshot = Snapshot::default();
    let mut add = |index, name: &[u8], kind: &[u8], parent: Option<u32>, master: Option<u32>| {
        let mut body = link_body(index, 1500, true, libc::ARPHRD_ETHER, name);
        let mut info = Vec::new();
        attribute(&mut info, 1, kind);
        attribute(&mut body, 18, &info);
        if let Some(i) = parent {
            attribute(&mut body, 5, &i.to_ne_bytes());
        }
        if let Some(i) = master {
            attribute(&mut body, 10, &i.to_ne_bytes());
        }
        snapshot.push(libc::RTM_NEWLINK, &body).unwrap();
    };
    add(10, b"bond0\0", b"bond\0", None, None);
    add(11, b"member\0", b"veth\0", Some(20), Some(10));
    add(12, b"bond0.5\0", b"vlan\0", Some(10), None);
    add(20, b"peer\0", b"veth\0", Some(11), None);
    let captures = [interface_name(b"bond0").unwrap()];
    for index in [10, 11, 12] {
        assert!(snapshot.check_host_overlap(index, &captures, &[]).is_err());
    }
    snapshot.check_host_overlap(20, &captures, &[]).unwrap();
    let first = interface_name(b"bond0.5").unwrap();
    assert!(snapshot.check_host_overlap(12, &[], &captures).is_err());
    assert!(snapshot.check_host_overlap(10, &[], &[first]).is_err());
    let mut second = link_body(13, 1500, true, libc::ARPHRD_ETHER, b"bond0.6\0");
    let mut info = Vec::new();
    attribute(&mut info, 1, b"vlan\0");
    attribute(&mut second, 18, &info);
    attribute(&mut second, 5, &10u32.to_ne_bytes());
    snapshot.push(libc::RTM_NEWLINK, &second).unwrap();
    snapshot
        .check_host_overlap(12, &[], &[interface_name(b"bond0.6").unwrap()])
        .unwrap();
    snapshot.check_host_overlap(13, &[], &[first]).unwrap();
}

#[test]
fn host_broadcast_refresh_preserves_l2_and_l3_bindings_and_concurrent_mac_changes() {
    let ethernet = AuxLinkInfo {
        is_l2: true,
        local_mac: [2; 6],
        ..ACTIVE
    };
    let changed_mac = AuxLinkInfo {
        local_mac: [4; 6],
        ..ethernet
    };
    for (old, new) in [
        (ACTIVE, ACTIVE),
        (ethernet, ethernet),
        (ethernet, changed_mac),
    ] {
        assert_eq!(
            HostLinkChange::compare(old, new, true, true),
            HostLinkChange::Refresh(new)
        );
        assert_eq!(
            HostLinkChange::compare(old, new, false, true),
            HostLinkChange::Rebind
        );
        let changed_mtu = AuxLinkInfo {
            mtu: old.mtu + 1,
            ..new
        };
        assert_eq!(
            HostLinkChange::compare(old, changed_mtu, true, true),
            HostLinkChange::Rebind
        );
    }
}

#[test]
fn host_mac_notice_rechecks_without_retiring_but_unregister_and_down_are_sticky() {
    let name = interface_name(b"eth0").unwrap();
    let previous = AuxLinkInfo {
        is_l2: true,
        local_mac: [2; 6],
        ..ACTIVE
    };
    let observed = ObservedAuxLink {
        host: true,
        selector: LinkNotificationSelector {
            index: Some(7),
            ..LinkNotificationSelector::default()
        },
        ..Default::default()
    };
    for (kind, up, invalidated) in [
        (libc::RTM_NEWLINK, true, false),
        (libc::RTM_DELLINK, true, true),
        (libc::RTM_NEWLINK, false, true),
    ] {
        let mut body = link_body(7, 1420, up, libc::ARPHRD_ETHER, b"eth0\0");
        attribute(&mut body, 1, &[4; 6]);
        let mut changes = Changes::default();
        changes
            .inspect(
                &capture_notification(kind, &body),
                name,
                Some(previous),
                None,
                observed.clone(),
                None,
            )
            .unwrap();
        assert_eq!(changes.invalidated, invalidated);
        assert!(changes.recheck);
    }
    let mut default = route_body(2, 0);
    attribute(&mut default, 4, &7u32.to_ne_bytes());
    let mut changes = Changes::default();
    changes
        .inspect(
            &capture_notification(libc::RTM_NEWROUTE, &default),
            name,
            Some(previous),
            None,
            observed,
            None,
        )
        .unwrap();
    assert!(!changes.invalidated && !changes.recheck);
}

#[test]
fn host_private_tc_allows_delay_and_refuses_tag_writers() {
    let name = interface_name(b"wg0").unwrap();
    let inner = Some((interface_name(b"honk-host-0").unwrap(), 9, 1500));
    let observed = ObservedAuxLink {
        host: true,
        host_fifo: Some((9, 8)),
        ..Default::default()
    };
    for (kind, index, qdisc, invalid) in [
        (libc::RTM_NEWQDISC, 9, b"netem\0".as_slice(), false),
        (libc::RTM_NEWQDISC, 9, b"clsact\0", true),
        (libc::RTM_NEWTFILTER, 9, b"bpf\0", true),
        (libc::RTM_NEWTFILTER, 7, b"bpf\0", false),
    ] {
        let mut body = TcTarget {
            ifindex: index,
            parent: u32::MAX,
        }
        .body()
        .to_vec();
        attribute(&mut body, TCA_KIND, qdisc);
        if qdisc == b"netem\0" {
            let mut options = [0u8; 24];
            options[4..8].copy_from_slice(&8u32.to_ne_bytes());
            attribute(&mut body, 2, &options);
            private_host_qdisc(&body, 8, false).unwrap();
            assert!(private_host_qdisc(&body, 7, false).is_err());
        }
        let mut changes = Changes::default();
        changes
            .inspect(
                &capture_notification(kind, &body),
                name,
                Some(ACTIVE),
                inner,
                observed.clone(),
                None,
            )
            .unwrap();
        assert_eq!(changes.invalidated, invalid);
    }
}

#[test]
fn verify_host_fifo_checks_32_slot_admission_before_link_lookup() -> io::Result<()> {
    let watch = AuxLinkWatch::new_host(
        &MemoryBudget::new(4 << 20),
        std::iter::empty(),
        std::iter::empty(),
    )?;
    for (name, slots, reason) in [
        ("honk-host-0", 0, "invalid Host FIFO admission"),
        ("honk-host-0", 33, "invalid Host FIFO admission"),
        ("", 1, "invalid topology interface name"),
        ("", 32, "invalid topology interface name"),
    ] {
        let error = watch.verify_host_fifo(name, 9, slots).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), reason, "slots={slots}");
    }
    for limit in [0u32, 1, 31, 32, 33] {
        for netem in [false, true] {
            let mut body = TcTarget {
                ifindex: 9,
                parent: u32::MAX,
            }
            .body()
            .to_vec();
            body[8..12].copy_from_slice(&0x10000u32.to_ne_bytes());
            if netem {
                attribute(&mut body, TCA_KIND, b"netem\0");
                let mut options = [0; 24];
                options[4..8].copy_from_slice(&limit.to_ne_bytes());
                attribute(&mut body, 2, &options);
            } else {
                attribute(&mut body, TCA_KIND, b"pfifo\0");
                attribute(&mut body, 2, &limit.to_ne_bytes());
            }
            assert_eq!(
                private_host_qdisc(&body, 32, true).is_ok(),
                !netem && limit == 32
            );
            assert_eq!(
                private_host_qdisc(&body, 32, false).is_ok(),
                (1..=32).contains(&limit)
            );
        }
    }
    Ok(())
}
