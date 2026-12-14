//! Linux instruction and function metadata encoding, independent of the loader.
use std::os::fd::OwnedFd;

use aya_obj::btf::BtfKind;

#[cfg(test)]
mod tests;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Insn {
    pub(super) code: u8,
    pub(super) regs: u8,
    pub(super) off: i16,
    pub(super) imm: i32,
}

impl Insn {
    pub(super) const fn new(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Self {
        let regs = if cfg!(target_endian = "little") {
            dst | src << 4
        } else {
            dst << 4 | src
        };
        Self {
            code,
            regs,
            off,
            imm,
        }
    }
}

pub(super) const LDX_W: u8 = 0x61;
pub(super) const LDX_B: u8 = 0x71;
pub(super) const STX_W: u8 = 0x63;
pub(super) const MOV32_X: u8 = 0xbc;
pub(super) const XOR32_X: u8 = 0xac;
pub(super) const RSH32_K: u8 = 0x74;
pub(super) const AND32_K: u8 = 0x54;
pub(super) const AND_K: u8 = 0x57;
pub(super) const JEQ_K: u8 = 0x15;
pub(super) const JEQ32_K: u8 = 0x16;
pub(super) const LD_MAP: u8 = 0x18;
pub(super) const ST_W: u8 = 0x62;
pub(super) const ATOMIC_ADD_DW: u8 = 0xdb;
pub(super) const MOV_K: u8 = 0xb7;
pub(super) const MOV_X: u8 = 0xbf;
pub(super) const ADD_K: u8 = 0x07;
pub(super) const JA: u8 = 0x05;
pub(super) const CALL: u8 = 0x85;
pub(super) const EXIT: u8 = 0x95;

pub(super) const XDP_DROP: i32 = 1;
pub(super) const XDP_PASS: i32 = 2;
pub(super) const LDX_H: u8 = 0x69;
pub(super) const ADD_X: u8 = 0x0f;
pub(super) const LSH_K: u8 = 0x67;
pub(super) const RSH_K: u8 = 0x77;
pub(super) const BE16: u8 = 0xdc;
pub(super) const JGT_K: u8 = 0x25;
pub(super) const JGT_X: u8 = 0x2d;
pub(super) const JGE_K: u8 = 0x35;
pub(super) const JSET_K: u8 = 0x45;
pub(super) const JNE_K: u8 = 0x55;
pub(super) const JNE_X: u8 = 0x5d;
pub(super) const JNE32_K: u8 = 0x56;
pub(super) const JLT_K: u8 = 0xa5;
pub(super) const ST_H: u8 = 0x6a;
pub(super) const STX_H: u8 = 0x6b;
pub(super) const OR_K: u8 = 0x47;
pub(super) const TCP_TIME_WAIT: i32 = 7;
pub(super) const TCP_CLOSE: i32 = 8;
pub(super) const OUTER_SLOT: i32 = 0;
pub(super) const INNER_SLOT: i32 = 1;

// Resolved BTF fields are shared by the Host gateway and its TCX delay filter.
pub(super) struct HostLayout {
    pub(super) cast: i32,
    pub(super) sk: i16,
    pub(super) nfct: i16,
    pub(super) zone: Option<i16>,
    pub(super) skb_truesize: i16,
    pub(super) skb_end: i16,
    pub(super) disconnects: i32,
    pub(super) kernel_socket: (i32, i32),
    pub(super) mac_header: i16,
    pub(super) network_header: i16,
    pub(super) encapsulation: (i16, i32),
}

pub(super) struct Program {
    #[cfg(test)]
    pub(super) regions: Vec<(usize, &'static str)>,
    pub(super) insns: Vec<Insn>,
    pub(super) len: usize,
    pub(super) flags: u32,
    pub(super) dns_shadow: bool,
    pub(super) ifindex: u32,
    pub(super) routing_subprog: Option<RoutingSubprog>,
    pub(super) kfunc_btf: Option<OwnedFd>,
}

impl Program {
    pub(super) fn new() -> Self {
        Self {
            #[cfg(test)]
            regions: Vec::new(),
            insns: Vec::with_capacity(4096),
            len: 0,
            flags: 0,
            dns_shadow: false,
            ifindex: 0,
            routing_subprog: None,
            kfunc_btf: None,
        }
    }
}

#[repr(C)]
pub(super) struct FuncInfo {
    pub(super) insn_off: u32,
    pub(super) type_id: u32,
}

pub(super) struct RoutingSubprog {
    pub(super) insn_off: u32,
    pub(super) input_size: u32,
    pub(super) output_size: u32,
}

impl RoutingSubprog {
    pub(super) fn func_info(&self) -> [FuncInfo; 2] {
        [
            FuncInfo {
                insn_off: 0,
                type_id: 12,
            },
            FuncInfo {
                insn_off: self.insn_off,
                type_id: 14,
            },
        ]
    }
}

pub(super) fn build_gateway_btf(input_size: u32, output_size: u32) -> Vec<u8> {
    use BtfKind::{Array, Func, FuncProto, Int, Ptr, Struct};
    let mut strings = vec![0];
    let mut name = |s: &str| {
        let off = strings.len() as u32;
        strings.extend(s.bytes().chain([0]));
        off
    };
    let [words, ctx, input, output, ready] =
        ["words", "ctx", "input", "output", "ready"].map(&mut name);
    // IDs are one-based and local to this table; func_info names the FUNC, not its prototype.
    let mut types = Vec::new();
    let mut record = |name: u32, kind: BtfKind, vlen: u32, size: u32, payload: &[u32]| {
        types.extend([name, (kind as u32) << 24 | vlen, size]);
        types.extend_from_slice(payload);
    };
    record(name("int"), Int, 0, 4, &[1 << 24 | 32]);
    record(name("u32"), Int, 0, 4, &[32]);
    record(name("u64"), Int, 0, 8, &[64]);
    for (id, size, tag) in [
        (4, input_size, "honk_gw_in"),
        (7, output_size, "honk_gw_out"),
    ] {
        record(0, Array, 0, 0, &[3, 2, size / 8]);
        record(name(tag), Struct, 1, size, &[words, id, 0]);
        record(0, Ptr, 0, id + 1, &[]);
    }
    record(0, Ptr, 0, 0, &[]);
    record(0, FuncProto, 1, 1, &[ctx, 10]);
    record(name("honk_gw_main"), Func, 1, 11, &[]);
    record(0, FuncProto, 3, 1, &[input, 6, output, 9, ready, 2]);
    record(name("honk_gw_route"), Func, 1, 13, &[]);
    let len = (types.len() * 4) as u32;
    let mut bytes = Vec::with_capacity(24 + len as usize + strings.len());
    bytes.extend(0xeb9fu16.to_ne_bytes());
    bytes.extend([1, 0]);
    bytes.extend(
        [24, 0, len, len, strings.len() as u32]
            .into_iter()
            .chain(types)
            .flat_map(u32::to_ne_bytes),
    );
    bytes.extend(strings);
    bytes
}
