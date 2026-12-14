//! Common Linux reference streams for the physical, auxiliary and Host emitters.
use super::*;

macro_rules! fixture {
    ($name:expr) => {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/gateway/",
            $name,
            ".bin"
        ))
        .as_slice()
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
