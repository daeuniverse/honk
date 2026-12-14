use super::fixtures::{assert_route_calls, assert_stream, fixture, map_fds, routing};
use super::*;

// Numeric roles from the pre-extraction Linux fixtures. No descriptor is opened or borrowed here.
const MAPS: MapOperands = MapOperands {
    realms: 3,
    local_root: 5,
    hold: 6,
    fragments: 7,
    stats: 8,
    scratch: 9,
    mode_flags: 10,
};
const CT: GatewayCt = GatewayCt {
    funcs: CtCalls {
        lookup: 713,
        release: 729,
        lookup_offset: 0,
        release_offset: 0,
    },
    tcp_state: 37,
};

fn xdp(data: bool, vlan: bool) -> Ingress<'static> {
    const BROADCASTS: &[Ipv4Addr] = &[Ipv4Addr::new(192, 0, 2, 255)];
    Ingress::Xdp {
        ifindex: 17,
        broadcasts: BROADCASTS,
        queues: 1,
        counters: 4,
        xsks: 11,
        data,
        vlan_kfunc: vlan.then_some(751),
    }
}

fn inputs(routing: &[bpf_insn]) -> GatewayOperands<'_> {
    GatewayOperands {
        maps: &MAPS,
        routing,
        shadow: false,
        dns: None,
        arbitration: None,
    }
}

#[test]
fn physical_xdp_matches_linux_boot_and_data_slots() {
    let routing = routing();
    for (active, vlan, shadow, expected) in [
        (false, false, false, fixture!("boot")),
        (true, false, false, fixture!("data")),
        (false, true, false, fixture!("boot-vlan")),
        (true, true, false, fixture!("data-vlan")),
        // Without arbitration, shadow only changes load metadata.
        (true, false, true, fixture!("data")),
    ] {
        let gateway = GatewayOperands {
            shadow,
            ..inputs(&routing)
        };
        let program = emit_ingress(xdp(active, vlan), &gateway, CT).unwrap();
        assert_stream(
            &program,
            expected,
            &format!("XDP data={active} framing=Ethernet vlan={vlan}"),
        );
        assert_eq!(
            (program.flags, program.ifindex),
            if vlan { (96, 17) } else { (32, 0) }
        );
        assert_eq!(program.dns_shadow, shadow);
    }
}

#[test]
fn xdp_preserves_independent_kfunc_indices() {
    let routing = routing();
    for (lookup_offset, release_offset) in [(0, 1), (1, 0)] {
        let ct = GatewayCt {
            funcs: CtCalls {
                lookup_offset,
                release_offset,
                ..CT.funcs
            },
            ..CT
        };
        let p = emit_ingress(xdp(true, true), &inputs(&routing), ct).unwrap();
        let kfuncs: Vec<_> = p
            .insns
            .iter()
            .filter(|i| i.code == 0x85 && i.regs == 0x20)
            .map(|i| (i.imm, i.off))
            .collect();
        assert_eq!(
            kfuncs,
            [(751, 0), (713, lookup_offset), (729, release_offset)]
        );
        assert_eq!(p.insns[36].imm, -61); // Linux ENODATA, not Darwin's -96.
    }
}

#[test]
fn managed_dns_replay_targets_one_route_and_keeps_map_roles() {
    let routing = routing();
    let gateway = GatewayOperands {
        dns: Some(DnsOperands {
            facts: 12,
            epochs: 13,
        }),
        arbitration: Some(GuardOperands {
            guards: 14,
            control: 15,
        }),
        shadow: true,
        ..inputs(&routing)
    };
    let aux = Ingress::Auxiliary {
        hook: auxiliary::Ingress {
            devices: 18,
            gate: 19,
            realms: MAPS.realms,
            scratch: 20,
            realm: 7,
        },
        broadcasts: &[],
    };
    for (ingress, expected, flags, case) in [
        (
            xdp(true, false),
            fixture!("managed-xdp", arch),
            32,
            "managed XDP framing=Ethernet vlan=false",
        ),
        (
            aux,
            fixture!("managed-aux", arch),
            0,
            "managed auxiliary framing=BareIp vlan=n/a",
        ),
    ] {
        let p = emit_ingress(ingress, &gateway, CT).unwrap();
        assert_stream(&p, expected, case);
        assert_eq!((p.flags, p.ifindex), (flags, 0));
        assert!(p.dns_shadow);
        assert_route_calls(&p, 2);
    }

    // WAN shares arbitration but never gets the LAN facts. Static downshift
    // retains that arbitration while native-pending rows still exist.
    let wan = GatewayOperands {
        dns: None,
        ..gateway
    };
    let pending = GatewayOperands {
        shadow: false,
        ..wan
    };
    let shadow = emit_ingress(xdp(true, false), &wan, CT).unwrap();
    let downshift = emit_ingress(xdp(true, false), &pending, CT).unwrap();
    assert!(shadow.dns_shadow && !downshift.dns_shadow);
    for program in [&shadow, &downshift] {
        let fds = map_fds(program);
        assert!(
            fds.contains(&14) && fds.contains(&15),
            "missing guards/control: {fds:?}"
        );
        assert!(
            !fds.contains(&12) && !fds.contains(&13),
            "unexpected DNS maps: {fds:?}"
        );
        assert_route_calls(program, 1);
    }
    assert_eq!(shadow.insns, downshift.insns);
}

#[test]
fn reports_real_gateway_regions_and_statistics() {
    let routing = routing();
    let p = emit_ingress(xdp(true, false), &inputs(&routing), CT).unwrap();
    let regions = fixtures::regions("data");
    let text = diagnostics::listing(&p, &regions);
    assert!(text.contains("total [0..2474): slots=2474"));
    assert!(text.contains("route.body [2472..2474): slots=2 insns=2"));
    assert!(
        diagnostics::describe(&p, &regions, 2302)
            .contains("[route.cold] 2302: call pseudo PC 2472")
    );
    assert_eq!(text.lines().filter(|s| s.contains("; code=")).count(), 2474);
}
