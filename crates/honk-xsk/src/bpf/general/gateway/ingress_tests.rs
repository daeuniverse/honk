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

pub(super) fn routing() -> [bpf_insn; 2] {
    [(0xb7, 1), (0x95, 0)].map(|(code, imm)| bpf_insn {
        code,
        _bitfield_1: bpf_insn::new_bitfield_1(0, 0),
        off: 0,
        imm,
    })
}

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

pub(super) fn assert_stream(program: &Program, expected: &[u8], routing_len: usize, case: &str) {
    if std::env::var_os("HONK_GATEWAY_DUMP").is_some() {
        println!(
            "{case} flags={} shadow={}\n{}",
            program.flags,
            program.dns_shadow,
            diagnostics::listing(program)
        );
    }
    let (slots, tail) = expected.as_chunks::<8>();
    assert!(!slots.is_empty() && tail.is_empty());
    assert_eq!(program.len, slots.len());
    assert_eq!(program.insns.len(), slots.len());
    for (pc, (insn, want)) in program.insns.iter().zip(slots).enumerate() {
        let mut bytes = [insn.code, insn.regs, 0, 0, 0, 0, 0, 0];
        bytes[2..4].copy_from_slice(&insn.off.to_le_bytes());
        bytes[4..].copy_from_slice(&insn.imm.to_le_bytes());
        assert_eq!(
            &bytes,
            want,
            "{case} flags={} {}",
            program.flags,
            diagnostics::describe(program, pc)
        );
    }
    assert!(program.kfunc_btf.is_none());
    let route = program.routing_subprog.as_ref().unwrap();
    let start = (slots.len() - routing_len) as u32;
    assert_eq!(
        (route.insn_off, route.input_size, route.output_size),
        (start, 128, 376)
    );
    assert_eq!(
        route.func_info().map(|f| (f.insn_off, f.type_id)),
        [(0, 12), (start, 14)]
    );
}

#[test]
fn physical_xdp_matches_linux_boot_and_data_slots() {
    let boot = include_bytes!("../../../../tests/fixtures/gateway/boot.bin");
    let data = include_bytes!("../../../../tests/fixtures/gateway/data.bin");
    let boot_vlan = include_bytes!("../../../../tests/fixtures/gateway/boot-vlan.bin");
    let data_vlan = include_bytes!("../../../../tests/fixtures/gateway/data-vlan.bin");
    let routing = routing();
    for (active, vlan, shadow, expected) in [
        (false, false, false, boot.as_slice()),
        (true, false, false, data.as_slice()),
        (false, true, false, boot_vlan.as_slice()),
        (true, true, false, data_vlan.as_slice()),
        // A WAN candidate can have no DNS maps and only one routing call.
        (true, false, true, data.as_slice()),
    ] {
        let gateway = GatewayOperands {
            shadow,
            ..inputs(&routing)
        };
        let program = emit_ingress(xdp(active, vlan), &gateway, CT).unwrap();
        assert_stream(
            &program,
            expected,
            routing.len(),
            if active { "XDP data" } else { "XDP boot" },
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
    // The extra AArch64 scratch exchange also changes subsequent branch offsets.
    #[cfg(target_arch = "aarch64")]
    let (physical, auxiliary) = (
        include_bytes!("../../../../tests/fixtures/gateway/managed-xdp-aarch64.bin").as_slice(),
        include_bytes!("../../../../tests/fixtures/gateway/managed-aux-aarch64.bin").as_slice(),
    );
    #[cfg(target_arch = "x86_64")]
    let (physical, auxiliary) = (
        include_bytes!("../../../../tests/fixtures/gateway/managed-xdp-x86_64.bin").as_slice(),
        include_bytes!("../../../../tests/fixtures/gateway/managed-aux-x86_64.bin").as_slice(),
    );
    for (ingress, expected, flags, case) in [
        (xdp(true, false), physical, 32, "managed XDP"),
        (aux, auxiliary, 0, "managed auxiliary"),
    ] {
        let p = emit_ingress(ingress, &gateway, CT).unwrap();
        assert_stream(&p, expected, routing.len(), case);
        assert_eq!((p.flags, p.ifindex), (flags, 0));
        assert!(p.dns_shadow);
        let route = p.routing_subprog.unwrap().insn_off as i64;
        let calls: Vec<_> = p
            .insns
            .iter()
            .enumerate()
            .filter(|(_, i)| i.code == 0x85 && i.regs == 0x10)
            .map(|(pc, i)| pc as i64 + 1 + i64::from(i.imm))
            .collect();
        assert_eq!(calls, [route, route]);
    }
}

#[test]
fn reports_real_gateway_regions_and_statistics() {
    let routing = routing();
    let p = emit_ingress(xdp(true, false), &inputs(&routing), CT).unwrap();
    assert_eq!(
        p.regions.iter().map(|r| r.1).collect::<Vec<_>>(),
        [
            "ingress.parse",
            "icmp.quote",
            "ownership.ct",
            "route.cold",
            "ownership.insert",
            "fragments",
            "verdict",
            "route.body"
        ]
    );
    let text = diagnostics::listing(&p);
    assert!(text.contains("total [0..2474): slots=2474"));
    assert!(text.contains("route.body [2472..2474): slots=2 insns=2"));
    assert!(diagnostics::describe(&p, 2302).contains("[route.cold] 2302: call pseudo PC 2472"));
    assert_eq!(text.lines().filter(|s| s.contains("; code=")).count(), 2474);
}
