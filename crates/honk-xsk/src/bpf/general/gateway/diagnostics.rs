//! Test-only slot-PC diagnostics. Ranges are half-open; counts include malformed slots.
use std::fmt::Write;

use crate::bpf::encoding::{Insn, Program};

// Stack references count encoded r10 operands, not aliases or verifier stack usage.
fn counts(i: &Insn, high: bool) -> [usize; 8] {
    let (c, src) = (i.code, i.regs >> 4);
    let live = usize::from(!high);
    let jump = matches!(c & 7, 5 | 6) && !matches!(c & 0xf0, 0x80 | 0x90);
    [
        1,
        live,
        live * usize::from(jump),
        live * usize::from(c == 0x85 && src == 0),
        live * usize::from(c == 0x85 && src == 2),
        live * usize::from(c == 0x85 && src == 1),
        live * usize::from(c == 0x18 && matches!(src, 1 | 2)),
        live * usize::from(i.regs & 15 == 10 || src == 10),
    ]
}

fn summary(name: &str, start: usize, end: usize, c: [usize; 8]) -> String {
    let [slots, insns, branches, helpers, kfuncs, calls, maps, stack] = c;
    format!(
        "{name} [{start}..{end}): slots={slots} insns={insns} branches={branches} helpers={helpers} kfuncs={kfuncs} pseudo-calls={calls} maps={maps} stack-refs={stack}\n"
    )
}

pub(super) fn listing(p: &Program, regions: &[(usize, &str)]) -> String {
    let n = p.insns.len();
    let prefix =
        std::iter::once((0, "<unmarked>")).filter(|_| regions.first().is_none_or(|m| m.0 != 0));
    let mut regions = prefix.chain(regions.iter().copied()).peekable();
    let (mut headings, mut body, mut total, mut high) =
        (String::new(), String::new(), [0; 8], false);
    while let Some((start, name)) = regions.next() {
        let start = start.min(n);
        let end = regions.peek().map_or(n, |m| m.0.min(n));
        let mut region = [0; 8];
        let _ = writeln!(body, "-- {name} [{start}..{end}) --");
        for pc in start..end {
            let i = &p.insns[pc];
            for (sum, value) in region.iter_mut().zip(counts(i, high)) {
                *sum += value;
            }
            let _ = writeln!(body, "{}", render(p, pc, high));
            high = !high && i.code == 0x18;
        }
        headings.push_str(&summary(name, start, end, region));
        for (sum, value) in total.iter_mut().zip(region) {
            *sum += value;
        }
    }
    let mut out = summary("total", 0, n, total);
    let _ = writeln!(out, "declared len={} actual slots={n}", p.len);
    out.push_str(&headings);
    out.push_str(&body);
    out
}

pub(super) fn describe(p: &Program, regions: &[(usize, &str)], pc: usize) -> String {
    let region = regions.partition_point(|m| m.0 <= pc);
    let name = region.checked_sub(1).map_or("<unmarked>", |j| regions[j].1);
    // A single walk handles even malformed high slots whose opcode happens to be 0x18.
    let mut at = 0;
    while at < pc.min(p.insns.len()) {
        at += if p.insns[at].code == 0x18 { 2 } else { 1 };
    }
    format!("[{name}] {}", render(p, pc, at > pc))
}

fn reg(n: u8, bits: u8) -> String {
    format!(
        "{}{n}{}",
        if bits == 32 { 'w' } else { 'r' },
        if n > 10 { "!" } else { "" }
    )
}

fn render(p: &Program, pc: usize, high: bool) -> String {
    let Some(i) = p.insns.get(pc) else {
        return format!("{pc:04}: <out of range>");
    };
    let (c, d, s) = (i.code, i.regs & 15, i.regs >> 4);
    let (class, op) = (c & 7, c >> 4);
    let bits = if matches!(class, 4 | 6) { 32 } else { 64 };
    let dst = reg(d, bits);
    let rhs = if c & 8 != 0 {
        reg(s, bits)
    } else {
        i.imm.to_string()
    };
    let target = |delta: i64| {
        let to = pc as i128 + 1 + i128::from(delta);
        let valid = (0..p.insns.len() as i128).contains(&to);
        format!("PC {to} (in-range={valid})")
    };
    let unknown = || format!("unknown opcode {c:#04x}");
    let text = if high {
        let bad = c != 0 || i.regs != 0 || i.off != 0;
        let low = pc.saturating_sub(1);
        format!("LD_IMM64 high for PC {low} malformed={bad}")
    } else if c == 0x18 {
        let kind = match s {
            0 => "scalar",
            1 => "map-fd",
            2 => "map-value",
            _ => "unknown-pseudo",
        };
        match p.insns.get(pc + 1) {
            Some(hi) => {
                let value = u64::from(i.imm as u32) | (u64::from(hi.imm as u32) << 32);
                format!(
                    "LD_IMM64 {dst}, {kind} {value:#018x} (lo={} hi={})",
                    i.imm, hi.imm
                )
            }
            None => format!("LD_IMM64 {dst}, {kind} lo={} <truncated>", i.imm),
        }
    } else if c == 0x85 {
        match s {
            0 => format!("call helper id={}", i.imm),
            1 => format!("call pseudo {} ({:+})", target(i64::from(i.imm)), i.imm),
            2 => format!("call kfunc btf_id={} fd-index={:+}", i.imm, i.off),
            _ => format!("call unknown src={s} imm={}", i.imm),
        }
    } else if c == 0x95 {
        "exit".into()
    } else if matches!(class, 5 | 6) {
        let cmp = [
            "?", "==", ">u", ">=u", "&!=0", "!=", ">s", ">=s", "?", "?", "<u", "<=u", "<s", "<=s",
            "?", "?",
        ][usize::from(op)];
        if c == 0x05 {
            format!("goto {} ({:+})", target(i64::from(i.off)), i.off)
        } else if cmp != "?" && op != 0 {
            format!(
                "JMP{bits} if {dst} {cmp} {rhs} goto {} ({:+})",
                target(i64::from(i.off)),
                i.off
            )
        } else {
            unknown()
        }
    } else if c == 0xdc && matches!(i.imm, 16 | 32 | 64) {
        format!(
            "END be{} {}",
            i.imm,
            reg(d, if i.imm == 64 { 64 } else { 32 })
        )
    } else if matches!(class, 4 | 7) {
        let alu = [
            "add", "sub", "?", "?", "or", "and", "lsh", "rsh", "?", "?", "xor", "mov", "?", "?",
            "?", "?",
        ][usize::from(op)];
        if alu == "?" {
            unknown()
        } else {
            format!("ALU{bits} {alu} {dst}, {rhs}")
        }
    } else if (matches!(class, 1..=3) && c & 0xe0 == 0x60) || matches!(c, 0xc3 | 0xdb) {
        let width = [32, 16, 8, 64][usize::from((c >> 3) & 3)];
        let value_bits = if width == 64 { 64 } else { 32 };
        let base = reg(if class == 1 { s } else { d }, 64);
        let mem = format!("u{width}[{base}{:+}]", i.off);
        if c & 0xe0 == 0xc0 {
            let atomic = match i.imm {
                0 => "add",
                1 => "fetch-add",
                0xe1 => "xchg",
                0xf1 => "cmpxchg",
                _ => "unknown",
            };
            format!(
                "atomic {atomic} {mem}, {} (imm={:#x})",
                reg(s, value_bits),
                i.imm
            )
        } else if class == 1 {
            format!("LDX {} = {mem}", reg(d, value_bits))
        } else {
            let value = if class == 3 {
                reg(s, value_bits)
            } else {
                i.imm.to_string()
            };
            format!("ST {mem} = {value}")
        }
    } else {
        unknown()
    };
    format!(
        "{pc:04}: {text} ; code={c:02x} regs={:02x} off={:+} imm={:#010x}",
        i.regs, i.off, i.imm
    )
}

#[test]
fn annotates_targets_regions_and_double_slots() {
    use super::GatewayBuilder;
    use aya_obj::generated::bpf_insn;
    let mut b = GatewayBuilder::new();
    let regions = [(0, "setup"), (6, "dispatch"), (9, "route.body")];
    b.constant(1, 0x1234_5678_89ab_cdef);
    b.map(2, 17);
    let done = b.target();
    b.goto(done);
    b.helper(1);
    b.bind(done);
    b.emit(0x85, 0, 2, 1, 713);
    b.route_call();
    b.emit(0x95, 0, 0, 0, 0);
    let exit = bpf_insn {
        code: 0x95,
        _bitfield_1: bpf_insn::new_bitfield_1(0, 0),
        off: 0,
        imm: 0,
    };
    let mut p = b.finish(&[exit], false).unwrap();
    let text = listing(&p, &regions);
    for want in [
        "total [0..10): slots=10 insns=8 branches=1 helpers=1 kfuncs=1 pseudo-calls=1 maps=1",
        "setup [0..6): slots=6 insns=4",
        "dispatch [6..9)",
        "route.body [9..10)",
        "scalar 0x1234567889abcdef",
        "map-fd",
        "0004: goto PC 6",
        "0006: call kfunc btf_id=713 fd-index=+1",
        "0007: call pseudo PC 9",
    ] {
        assert!(text.contains(want), "missing {want} in {text}");
    }
    assert!(describe(&p, &regions, 1).contains("[setup] 0001: LD_IMM64 high"));
    assert!(describe(&p, &regions, 9).contains("[route.body] 0009: exit"));
    assert!(describe(&p, &regions, 10).contains("out of range"));
    p.insns.truncate(1);
    assert!(listing(&p, &regions).contains("<truncated>"));
}
