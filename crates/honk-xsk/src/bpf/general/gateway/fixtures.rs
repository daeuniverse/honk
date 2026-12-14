//! Common Linux reference streams for the physical, auxiliary and Host emitters.
use super::*;

macro_rules! fixture {
    ($name:expr) => {
        (
            $name,
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/gateway/",
                $name,
                ".bin"
            ))
            .as_slice(),
        )
    };
    ($name:literal, arch) => {{
        #[cfg(target_arch = "aarch64")]
        let bytes = fixture!(concat!($name, "-aarch64"));
        #[cfg(target_arch = "x86_64")]
        let bytes = fixture!(concat!($name, "-x86_64"));
        bytes
    }};
}
pub(super) use fixture;

pub(super) fn routing() -> [bpf_insn; 2] {
    [(0xb7, 1), (0x95, 0)].map(|(code, imm)| bpf_insn {
        code,
        _bitfield_1: bpf_insn::new_bitfield_1(0, 0),
        off: 0,
        imm,
    })
}

pub(super) fn map_fds(program: &Program) -> std::collections::BTreeSet<i32> {
    program
        .insns
        .iter()
        .filter(|i| i.code == 0x18 && i.regs >> 4 == 1)
        .map(|i| i.imm)
        .collect()
}

pub(super) fn assert_route_calls(program: &Program, count: usize) {
    let start = (program.insns.len() - routing().len()) as i64;
    let targets: Vec<_> = program
        .insns
        .iter()
        .enumerate()
        .filter(|(_, i)| i.code == 0x85 && i.regs == 0x10)
        .map(|(pc, i)| pc as i64 + 1 + i64::from(i.imm))
        .collect();
    assert_eq!(targets, vec![start; count]);
}

// PCs belong to the frozen Linux streams, not the candidate. A changed emitter
// must not be able to move the diagnostic boundary along with its first bad slot.
pub(super) fn regions(name: &str) -> Vec<(usize, &'static str)> {
    let names = if name.starts_with("host-") {
        [
            "host.parse",
            "host.identity",
            "host.ownership",
            "host.route",
            "host.publish",
            "host.fragments",
            "host.verdict",
            "route.body",
        ]
    } else {
        [
            "ingress.parse",
            "icmp.quote",
            "ownership.ct",
            "route.cold",
            "ownership.insert",
            "fragments",
            "verdict",
            "route.body",
        ]
    };
    let (starts, replay) = match name {
        "boot" => ([0, 1175, 2056, 2171, 2310, 2312, 2374, 2427], None),
        "data" => ([0, 1175, 2056, 2171, 2310, 2351, 2413, 2472], None),
        "boot-vlan" => ([0, 1191, 2072, 2187, 2326, 2328, 2390, 2443], None),
        "data-vlan" => ([0, 1191, 2072, 2187, 2326, 2367, 2429, 2524], None),
        "managed-xdp-x86_64" => ([0, 1169, 2050, 2288, 2537, 2856, 2918, 2977], Some(2431)),
        "managed-xdp-aarch64" => ([0, 1169, 2050, 2288, 2539, 2858, 2920, 2979], Some(2431)),
        "managed-aux-x86_64" => ([0, 1796, 3359, 3595, 3923, 4245, 4315, 4409], Some(3776)),
        "managed-aux-aarch64" => ([0, 1796, 3359, 3595, 3925, 4247, 4317, 4411], Some(3776)),
        "host-bare" => ([0, 1851, 2004, 2328, 2577, 3074, 3123, 3298], None),
        "host-ethernet" => ([0, 1898, 2051, 2375, 2624, 3121, 3170, 3345], None),
        "host-probe" => ([0, 1906, 2059, 2383, 2632, 3129, 3178, 3356], None),
        "host-probe-dns-x86_64" => ([0, 1906, 2061, 2385, 2785, 3282, 3331, 3509], Some(2635)),
        "host-probe-dns-aarch64" => ([0, 1906, 2061, 2385, 2787, 3284, 3333, 3511], Some(2635)),
        _ => panic!("unknown Linux reference: {name}"),
    };
    let mut regions: Vec<_> = starts.into_iter().zip(names).collect();
    if let Some(pc) = replay {
        regions.insert(4, (pc, "route.dns"));
    }
    regions
}

pub(super) fn assert_stream(program: &Program, (name, expected): (&str, &[u8]), case: &str) {
    let regions = regions(name);
    let (slots, tail) = expected.as_chunks::<8>();
    let actual = program.insns.len();
    let context = format!(
        "{case} fixture={name} arch={} shadow={} flags={} expected={} actual={actual}",
        std::env::consts::ARCH,
        program.dns_shadow,
        program.flags,
        slots.len()
    );
    assert!(
        !slots.is_empty() && tail.is_empty(),
        "{context}: malformed fixture"
    );
    if std::env::var_os("HONK_GATEWAY_DUMP").is_some() {
        println!("{context}\n{}", diagnostics::listing(program, &regions));
    }
    for (pc, (insn, want)) in program.insns.iter().zip(slots).enumerate() {
        let mut bytes = [insn.code, insn.regs, 0, 0, 0, 0, 0, 0];
        bytes[2..4].copy_from_slice(&insn.off.to_le_bytes());
        bytes[4..].copy_from_slice(&insn.imm.to_le_bytes());
        assert_eq!(
            &bytes,
            want,
            "{context}: first difference at PC {pc}: {}",
            diagnostics::describe(program, &regions, pc)
        );
    }
    if actual != slots.len() {
        let pc = actual.min(slots.len());
        let kind = if actual < slots.len() {
            "missing"
        } else {
            "extra"
        };
        panic!(
            "{context}: {kind} slot at PC {pc}: {} reference={:?}",
            diagnostics::describe(program, &regions, pc),
            slots.get(pc)
        );
    }
    assert_eq!(program.len, actual, "{context}: declared length");
    assert!(program.kfunc_btf.is_none(), "{context}");
    let start = (slots.len() - routing().len()) as u32;
    assert!(
        regions.windows(2).all(|pair| pair[0].0 < pair[1].0),
        "{context}"
    );
    assert_eq!(
        regions.last(),
        Some(&(start as usize, "route.body")),
        "{context}"
    );
    let route = program
        .routing_subprog
        .as_ref()
        .expect("missing routing subprogram");
    assert_eq!(
        (route.insn_off, route.input_size, route.output_size),
        (start, 128, 376),
        "{context}"
    );
    assert_eq!(
        route.func_info().map(|f| (f.insn_off, f.type_id)),
        [(0, 12), (start, 14)],
        "{context}"
    );
}
