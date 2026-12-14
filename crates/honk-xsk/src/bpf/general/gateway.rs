mod assembly;
mod auxiliary;
#[cfg(all(test, target_endian = "little"))]
mod diagnostics;
mod emit;
mod layout;
mod stack;
mod typed;
use assembly::{AssemblyError, INPUT_BYTES, OUTPUT_BYTES};
use emit::*;
use layout::{input, key};
use typed::{Reg::*, Width::*, fp};
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub(in crate::bpf) use linux::build;
#[cfg(target_os = "linux")]
pub(super) use linux::build_auxiliary;
mod host;
#[cfg(target_os = "linux")]
pub(super) use host::build as build_host;
mod ownership;

#[cfg(target_os = "linux")]
use super::*;
#[cfg(target_os = "macos")]
use crate::bpf::encoding::*;
use aya_obj::generated::bpf_insn;
use honk_ebpf_common::xdp::{
    HIDDEN_VLAN, INLINE_VLAN, METADATA_LEN, METADATA_VERSION, RX_VLAN_CHECKED,
};
use honk_ebpf_common::xdp_gateway::{
    FRAGMENT_TTL_NS, GATEWAY_DNS_BITMAP_OFFSET, GATEWAY_DNS_READY, GATEWAY_ROUTE_NEED_DNS,
    GatewayReason, HOLD_REFRESH_NS,
};
use honk_ebpf_common::{
    DATAPATH_FLAG_OFFLOAD_RULE_DIRECT, IpVersionType, L4ProtoType,
    ROUTING_INPUT_ALLOW_DIRECT_FINALITY, ROUTING_INPUT_MAC_PRESENT,
};
use std::{net::Ipv4Addr, os::fd::RawFd};

// Immediates target the Linux UAPI, not the test runner's errno table.
#[cfg(target_os = "linux")]
use libc::{EEXIST, ENODATA, ENOENT};
#[cfg(target_os = "macos")]
const ENODATA: i32 = 61;
#[cfg(target_os = "macos")]
const ENOENT: i32 = 2;
#[cfg(target_os = "macos")]
const EEXIST: i32 = 17;

const LDX_DW: u8 = 0x79;
const ST_DW: u8 = 0x7a;
const STX_DW: u8 = 0x7b;
const STX_B: u8 = 0x73;
const SUB_X: u8 = 0x1f;
const JLT_X: u8 = 0xad;
const JLE_X: u8 = 0xbd;
const JLE_K: u8 = 0xb5;
const CMPXCHG: i32 = 0xf1;
const MAX_EXTENSION_HEADERS: usize = 8;
const MAX_EXTENSION_BYTES: i32 = 256;
const MAX_PACKET_CURSOR: i32 = 22 + 40 + MAX_EXTENSION_BYTES + 8 + 40 + MAX_EXTENSION_BYTES;
const PACKET_CURSOR_MASK: i32 = 1023;

// The fragment map preserves the original XDP verdict values across both hooks.
const VERDICT_DROP: i32 = 1;
const VERDICT_PASS: i32 = 2;
const VERDICT_ENDPOINT: i32 = 4;

const REALM: i16 = -16;
const FRAGMENT: i16 = -112;
const VALUE: i16 = -128;
const META: i16 = -160;
const LOCAL: i16 = -184;
const TUPLE: i16 = -224;
const DNS_KEY: i16 = TUPLE;
const OPTS: i16 = -240;
const FRAG_STATE: i16 = -244;
// Routing calls discard parser scratch; guarded insertion retries still need this packet's flags.
const CT_OPEN_FLAGS: i16 = -284;
const REASON: i16 = -292;
const VERDICT: i16 = -296;
const MAC: i16 = -304;
const _: () = assert!(
    INPUT_BYTES == 128
        && size_of::<honk_ebpf_common::RoutingInput>() == INPUT_BYTES as usize
        && OUTPUT_BYTES == 376
        && SCRATCH_INPUT % 8 == 0
        && SCRATCH_OUTPUT % 8 == 0
        && SCRATCH_INPUT as usize + INPUT_BYTES as usize <= SCRATCH_OUTPUT as usize
        && size_of::<honk_ebpf_common::KernelRouteOutput>() <= OUTPUT_BYTES as usize
);
const _: () = assert!(
    SCRATCH_OUTPUT as usize
        + GATEWAY_DNS_BITMAP_OFFSET
        + size_of::<honk_ebpf_common::DomainRouting>()
        <= size_of::<[u64; 64]>()
);

impl GatewayBuilder {
    fn map(&mut self, dst: u8, fd: RawFd) {
        self.emit(LD_MAP, dst, 1, 0, fd);
        self.emit(0, 0, 0, 0, 0);
    }
    fn lookup(&mut self, fd: RawFd, key: i16) {
        self.map(1, fd);
        self.address(2, key);
        self.helper(1);
    }
    fn update(&mut self, fd: RawFd, key: i16, value: i16, flags: i32) {
        self.map(1, fd);
        self.address(2, key);
        self.address(3, value);
        self.imm(4, flags);
        self.helper(2);
    }
    fn load_remaining(&mut self, dst: u8, offset: i16, bad: Target) {
        self.load(LDX_W, dst, 10, offset);
        self.jump(JGT_K, dst, 0, 0xffff, bad);
        // IPv4 total_len, IPv6 payload_len and their checked suffixes all fit in 16 bits.
        self.emit(AND_K, dst, 0, 0, 0xffff);
    }

    fn rebase_cursor(&mut self, bad: Target) {
        self.jump(JGT_K, 0, 0, MAX_PACKET_CURSOR, bad);
        self.emit(AND_K, 0, 0, 0, PACKET_CURSOR_MASK);
        self.store(STX_W, 10, CURSOR, 0);
        let data = if self.auxiliary.is_some() {
            auxiliary::SKB_DATA
        } else {
            0
        };
        self.load(LDX_W, 6, 9, data);
        self.emit(ADD_X, 6, 0, 0, 0);
        if self.auxiliary.is_none() {
            self.jump(JGT_X, 6, 7, 0, bad);
        }
        for register in 0..=4 {
            self.imm(register, 0);
        }
    }

    fn load_cursor(&mut self, dst: u8, bad: Target) {
        self.load(LDX_W, dst, 10, CURSOR);
        self.jump(JGT_K, dst, 0, MAX_PACKET_CURSOR, bad);
        self.emit(AND_K, dst, 0, 0, PACKET_CURSOR_MASK);
    }

    fn advance_cursor(&mut self, length: u8, bad: Target) {
        self.load_cursor(0, bad);
        self.emit(ADD_X, 0, length, 0, 0);
        self.rebase_cursor(bad);
    }

    fn bound(&mut self, bytes: i32, bad: Target) {
        self.mov(0, 6);
        self.add(0, bytes);
        if self.auxiliary.is_some() {
            self.pull_prefix(bytes, bad);
        } else {
            self.jump(JGT_X, 0, 7, 0, bad);
        }
    }

    fn pull_prefix(&mut self, bytes: i32, bad: Target) {
        let linear = self.target();
        self.jump(JLE_X, 0, 7, 0, linear);
        // The cursor bound is independent of any IP length declared on the wire.
        self.load_cursor(2, bad);
        self.add(2, bytes);
        self.load(LDX_W, 1, 10, FULL_LEN);
        self.jump(JGT_X, 2, 1, 0, bad);
        self.mov(1, 9);
        self.helper(auxiliary::SKB_PULL_DATA);
        self.jump(JNE_K, 0, 0, 0, bad);
        self.load(LDX_W, 7, 9, auxiliary::SKB_DATA_END);
        self.load(LDX_W, 0, 10, CURSOR);
        self.rebase_cursor(bad);
        self.mov(0, 6);
        self.add(0, bytes);
        self.jump(JGT_X, 0, 7, 0, bad);
        self.bind(linear);
    }

    fn prefix(&mut self, bytes: i32, remaining: i16, bad: Target) {
        self.load_remaining(0, remaining, bad);
        self.jump(JLT_K, 0, 0, bytes, bad);
        self.bound(bytes, bad);
    }
    fn stat(&mut self, maps: &MapOperands, reason: GatewayReason) {
        self.word(INDEX, reason as i32);
        self.stat_index(maps.stats);
    }
    fn stat_index(&mut self, fd: RawFd) {
        let absent = self.target();
        self.lookup(fd, INDEX);
        self.jump(JEQ_K, 0, 0, 0, absent);
        self.imm(1, 1);
        self.emit(ATOMIC_ADD_DW, 0, 1, 0, 0);
        self.bind(absent);
    }
    fn reason(&mut self, reason: GatewayReason, verdict: Target) {
        self.word(REASON, reason as i32);
        self.goto(verdict);
    }
}

fn layer2(
    b: &mut GatewayBuilder,
    ifindex: u32,
    maps: &MapOperands,
    vlan_kfunc: Option<u32>,
    bad: Target,
    unknown: Target,
) {
    b.zero(REALM, 16);
    b.zero(META, METADATA_LEN as i16);
    b.word(IS_QUOTE, 0);
    b.word(FRAG_STATE, 0);
    b.word(L2_LEN, 14);
    b.word(REALM, ifindex as i32);
    b.emit(ST_H, 10, 0, META, i32::from(METADATA_VERSION));
    b.emit(ST_H, 10, 0, META + 2, METADATA_LEN as i32);
    b.load(LDX_W, 0, 9, 16);
    b.store(STX_W, 10, META + 8, 0);
    b.word(META + 12, ifindex as i32);
    if let Some(kfunc) = vlan_kfunc {
        b.word(VALUE, 0);
        b.word(META + 4, RX_VLAN_CHECKED as i32);
        b.mov(1, 9);
        b.address(2, VALUE);
        b.address(3, VALUE + 2);
        b.emit(CALL, 0, 2, 0, kfunc as i32);
        let absent = b.target();
        b.jump(JEQ32_K, 0, 0, -ENODATA, absent);
        b.jump(JNE32_K, 0, 0, 0, bad);
        b.load(LDX_H, 0, 10, VALUE);
        b.emit(BE16, 0, 0, 0, 16);
        let valid = b.target();
        b.jump(JEQ_K, 0, 0, 0x8100, valid);
        b.jump(JNE_K, 0, 0, 0x88a8, bad);
        b.bind(valid);
        b.store(STX_H, 10, VALUE, 0);
        b.word(META + 4, (RX_VLAN_CHECKED | HIDDEN_VLAN) as i32);
        b.bind(absent);
    }
    b.load(LDX_W, 6, 9, 0);
    b.load(LDX_W, 7, 9, 4);
    b.bound(14, bad);
    b.load(LDX_W, 0, 6, 6);
    b.store(STX_W, 10, MAC, 0);
    b.load(LDX_H, 0, 6, 10);
    b.store(STX_H, 10, MAC + 4, 0);
    b.load(LDX_B, 0, 6, 0);
    b.emit(AND_K, 0, 0, 0, 1);
    b.store(STX_W, 10, INDEX, 0);
    b.load(LDX_H, 5, 6, 12);
    b.emit(BE16, 5, 0, 0, 16);
    b.add(6, 14);
    for tag in 0..2 {
        let [tagged, next] = b.targets();
        b.jump(JEQ_K, 5, 0, 0x8100, tagged);
        b.jump(JNE_K, 5, 0, 0x88a8, next);
        b.bind(tagged);
        b.bound(4, bad);
        b.store(STX_H, 10, META + 24 + tag * 2, 5);
        b.load(LDX_H, 0, 6, 0);
        b.emit(BE16, 0, 0, 0, 16);
        b.store(STX_H, 10, META + 20 + tag * 2, 0);
        b.load(LDX_H, 5, 6, 2);
        b.emit(BE16, 5, 0, 0, 16);
        b.add(6, 4);
        b.word(L2_LEN, 18 + i32::from(tag) * 4);
        b.emit(ST_H, 10, 0, META + 28, i32::from(tag) + 1);
        b.emit(ST_H, 10, 0, META + 30, i32::from(tag) + 1);
        b.load(LDX_W, 0, 10, META + 4);
        b.emit(OR_K, 0, 0, 0, INLINE_VLAN as i32);
        b.store(STX_W, 10, META + 4, 0);
        b.bind(next);
    }
    b.jump(JEQ_K, 5, 0, 0x8100, unknown);
    b.jump(JEQ_K, 5, 0, 0x88a8, unknown);
    b.load(LDX_W, 0, 10, L2_LEN);
    b.store(STX_H, 10, META + 16, 0);
    b.store(STX_H, 10, META + 18, 5);
    let no_hidden = b.target();
    b.load(LDX_W, 0, 10, META + 4);
    b.emit(AND_K, 0, 0, 0, HIDDEN_VLAN as i32);
    b.jump(JEQ_K, 0, 0, 0, no_hidden);
    b.load(LDX_H, 0, 10, META + 28);
    b.jump(JGT_K, 0, 0, 1, unknown);
    for offset in [META + 20, META + 24] {
        b.load(LDX_H, 0, 10, offset);
        b.store(STX_H, 10, offset + 2, 0);
    }
    b.load(LDX_H, 0, 10, VALUE);
    b.store(STX_H, 10, META + 24, 0);
    b.load(LDX_H, 0, 10, VALUE + 2);
    b.store(STX_H, 10, META + 20, 0);
    b.load(LDX_H, 0, 10, META + 28);
    b.add(0, 1);
    b.store(STX_H, 10, META + 28, 0);
    b.bind(no_hidden);
    b.load(LDX_H, 0, 10, META + 28);
    b.store(STX_W, 10, REALM + 4, 0);
    for tag in 0..2 {
        b.load(LDX_H, 0, 10, META + 24 + tag * 2);
        b.store(STX_H, 10, REALM + 8 + tag * 2, 0);
        b.load(LDX_H, 0, 10, META + 20 + tag * 2);
        b.emit(AND_K, 0, 0, 0, 4095);
        b.store(STX_H, 10, REALM + 12 + tag * 2, 0);
    }
    // Keep the EtherType and group bit across the realm helper.
    b.store(STX_W, 10, TCP_FLAGS, 5);
    b.load(LDX_W, 0, 10, INDEX);
    b.store(STX_W, 10, DSCP, 0);
    b.lookup(maps.realms, REALM);
    b.jump(JEQ_K, 0, 0, 0, unknown);
    b.load(LDX_W, 0, 0, 0);
    b.store(STX_W, 10, KEY, 0);
    b.store(STX_W, 10, FRAGMENT, 0);
    b.load(LDX_W, 5, 10, TCP_FLAGS);
}

struct ParseTargets {
    bad: Target,
    later: Target,
    done: Target,
    pass: Target,
    drop: Target,
}

fn parse_ip(
    b: &mut GatewayBuilder,
    quote: bool,
    ipv6: bool,
    broadcasts: &[std::net::Ipv4Addr],
    targets: &ParseTargets,
) {
    let bad = targets.bad;
    let state = if quote { INNER_FRAG } else { FRAG_STATE };
    let remaining = if quote { INNER_REMAIN } else { REMAIN };
    // A quoted walk starts only after the outer walk has completed.
    let ext_bytes = EXT_BYTES;
    if !quote {
        b.load(LDX_W, 0, 10, L2_LEN);
        b.rebase_cursor(bad);
    }
    b.word(state, 0);
    if ipv6 {
        b.word(ext_bytes, 0);
        if quote {
            b.load_remaining(0, QUOTE_AVAILABLE, bad);
            b.jump(JLT_K, 0, 0, 40, bad);
        }
        b.bound(40, bad);
        b.load(LDX_B, 0, 6, 0);
        b.emit(AND_K, 0, 0, 0, 0xf0);
        b.jump(JNE_K, 0, 0, 0x60, bad);
        b.word(key::FAMILY, 6);
        for (src, dst) in if quote {
            [(24, key::SRC), (8, key::DST)]
        } else {
            [(8, key::SRC), (24, key::DST)]
        } {
            b.copy(10, dst, 6, src, 16);
        }
        b.load(LDX_H, 0, 6, 4);
        b.emit(BE16, 0, 0, 0, 16);
        b.emit(AND_K, 0, 0, 0, 0xffff);
        b.store(STX_W, 10, remaining, 0);
        if quote {
            b.load_remaining(1, QUOTE_AVAILABLE, bad);
            b.jump(JLT_K, 1, 0, 40, bad);
            b.add(1, -40);
            b.jump(JGT_K, 1, 0, 0xffff, bad);
            b.emit(AND_K, 1, 0, 0, 0xffff);
            let declared = b.target();
            b.jump(JLE_X, 0, 1, 0, declared);
            b.store(STX_W, 10, remaining, 1);
            b.bind(declared);
        }
        if !quote {
            b.add(0, 40);
            check_packet_length(b, bad);
            b.load(LDX_H, 0, 6, 0);
            b.emit(BE16, 0, 0, 0, 16);
            b.emit(RSH_K, 0, 0, 0, 6);
            b.emit(AND_K, 0, 0, 0, 63);
            b.store(STX_W, 10, DSCP, 0);
            b.load(LDX_B, 0, 6, 7);
            b.store(STX_W, 10, HOP_LIMIT, 0);
            b.copy(10, FRAGMENT + 4, 10, key::FAMILY, 36);
            b.word(FRAGMENT + 44, 0);
            for offset in [8, 24] {
                let other = b.target();
                let prefix = honk_ebpf_common::DAE0_IPV6_PREFIX_HI;
                b.load(LDX_W, 0, 6, offset);
                b.jump(
                    JNE32_K,
                    0,
                    0,
                    u32::from_be((prefix >> 32) as u32) as i32,
                    other,
                );
                b.load(LDX_W, 0, 6, offset + 4);
                b.jump(
                    JEQ32_K,
                    0,
                    0,
                    u32::from_be(prefix as u32) as i32,
                    if b.auxiliary.is_some() {
                        targets.pass
                    } else {
                        targets.drop
                    },
                );
                b.bind(other);
            }
            if b.auxiliary.is_some() {
                auxiliary::special_ipv6(b, targets.pass);
            }
        }
        b.load(LDX_B, 5, 6, 6);
        b.imm(2, 40);
        b.advance_cursor(2, bad);
        for _ in 0..MAX_EXTENSION_HEADERS {
            let [options, auth, fragment, advance, next] = b.targets();
            for protocol in [0, 43, 60] {
                b.jump(JEQ_K, 5, 0, protocol, options);
            }
            b.jump(JEQ_K, 5, 0, 51, auth);
            b.jump(JEQ_K, 5, 0, 44, fragment);
            b.goto(targets.done);
            b.bind(options);
            b.prefix(2, remaining, bad);
            b.load(LDX_B, 2, 6, 1);
            b.add(2, 1);
            b.emit(LSH_K, 2, 0, 0, 3);
            b.goto(advance);
            b.bind(auth);
            b.prefix(2, remaining, bad);
            b.load(LDX_B, 2, 6, 1);
            b.add(2, 2);
            b.emit(LSH_K, 2, 0, 0, 2);
            b.goto(advance);
            b.bind(fragment);
            b.prefix(8, remaining, bad);
            if b.host_broadcasts.is_some() {
                b.load(LDX_B, 0, 6, 0);
                b.store(STX_W, 10, FRAGMENT + 44, 0);
            }
            b.load(LDX_W, 0, 10, ext_bytes);
            b.emit(AND_K, 0, 0, 0, 511);
            b.jump(JGT_K, 0, 0, MAX_EXTENSION_BYTES - 8, bad);
            b.load(LDX_W, 0, 10, state);
            b.jump(JSET_K, 0, 0, 4, bad);
            b.word(state, 4);
            if !quote {
                b.load(LDX_W, 0, 6, 4);
                b.store(STX_W, 10, FRAGMENT + 40, 0);
            }
            b.load(LDX_H, 0, 6, 2);
            b.emit(BE16, 0, 0, 0, 16);
            b.jump(JSET_K, 0, 0, 6, bad);
            let first = b.target();
            b.mov(1, 0);
            b.emit(AND_K, 1, 0, 0, 0xfff8);
            b.jump(JEQ_K, 1, 0, 0, first);
            b.word(state, 6);
            b.goto(targets.later);
            b.bind(first);
            let atomic = b.target();
            b.jump(JEQ_K, 0, 0, 0, atomic);
            b.emit(AND_K, 0, 0, 0, 1);
            b.jump(JEQ_K, 0, 0, 0, bad);
            b.word(state, 5);
            b.bind(atomic);
            b.imm(2, 8);
            b.bind(advance);
            b.jump(JGT_K, 2, 0, MAX_EXTENSION_BYTES, bad);
            b.load(LDX_W, 0, 10, ext_bytes);
            b.emit(AND_K, 0, 0, 0, 511);
            b.emit(ADD_X, 0, 2, 0, 0);
            b.jump(JGT_K, 0, 0, MAX_EXTENSION_BYTES, bad);
            b.emit(AND_K, 0, 0, 0, 511);
            b.store(STX_W, 10, ext_bytes, 0);
            b.load_remaining(0, remaining, bad);
            b.jump(JLT_X, 0, 2, 0, bad);
            b.emit(SUB_X, 0, 2, 0, 0);
            b.jump(JGT_K, 0, 0, 0xffff, bad);
            b.emit(AND_K, 0, 0, 0, 0xffff);
            b.store(STX_W, 10, remaining, 0);
            b.load(LDX_B, 5, 6, 0);
            b.advance_cursor(2, bad);
            b.goto(next);
            b.bind(next);
        }
        for protocol in [0, 43, 60, 51, 44] {
            b.jump(JEQ_K, 5, 0, protocol, bad);
        }
        b.goto(targets.done);
    } else {
        if quote {
            b.load_remaining(0, QUOTE_AVAILABLE, bad);
            b.jump(JLT_K, 0, 0, 20, bad);
        }
        b.bound(20, bad);
        b.load(LDX_B, 0, 6, 0);
        b.mov(2, 0);
        b.emit(AND_K, 0, 0, 0, 0xf0);
        b.jump(JNE_K, 0, 0, 0x40, bad);
        b.emit(AND_K, 2, 0, 0, 15);
        b.jump(JLT_K, 2, 0, 5, bad);
        b.emit(LSH_K, 2, 0, 0, 2);
        if b.auxiliary.is_none() {
            b.mov(0, 6);
            b.emit(ADD_X, 0, 2, 0, 0);
            b.jump(JGT_X, 0, 7, 0, bad);
        }
        b.load(LDX_H, 0, 6, 2);
        b.emit(BE16, 0, 0, 0, 16);
        b.emit(AND_K, 0, 0, 0, 0xffff);
        b.jump(JLT_X, 0, 2, 0, bad);
        b.mov(3, 0);
        b.emit(SUB_X, 3, 2, 0, 0);
        b.jump(JGT_K, 3, 0, 0xffff, bad);
        b.emit(AND_K, 3, 0, 0, 0xffff);
        b.store(STX_W, 10, remaining, 3);
        if quote {
            b.load_remaining(1, QUOTE_AVAILABLE, bad);
            b.jump(JLT_X, 1, 2, 0, bad);
            b.emit(SUB_X, 1, 2, 0, 0);
            b.jump(JGT_K, 1, 0, 0xffff, bad);
            b.emit(AND_K, 1, 0, 0, 0xffff);
            let declared = b.target();
            b.jump(JLE_X, 3, 1, 0, declared);
            b.store(STX_W, 10, remaining, 1);
            b.bind(declared);
        }
        if !quote {
            check_packet_length(b, bad);
        }
        b.word(key::FAMILY, 4);
        for (src, dst) in if quote {
            [(16, key::SRC), (12, key::DST)]
        } else {
            [(12, key::SRC), (16, key::DST)]
        } {
            b.emit(ST_DW, 10, 0, dst, 0);
            b.word(dst + 8, u32::from_ne_bytes([0, 0, 255, 255]) as i32);
            b.load(LDX_W, 0, 6, src);
            b.store(STX_W, 10, dst + 12, 0);
        }
        b.load(LDX_B, 5, 6, 9);
        b.store(STX_W, 10, key::PROTO, 5);
        if !quote {
            b.load(LDX_B, 0, 6, 1);
            b.emit(RSH_K, 0, 0, 0, 2);
            b.store(STX_W, 10, DSCP, 0);
            b.copy(10, FRAGMENT + 4, 10, key::FAMILY, 36);
            b.store(STX_W, 10, FRAGMENT + 44, 5);
            b.load(LDX_H, 0, 6, 4);
            b.store(STX_W, 10, FRAGMENT + 40, 0);
            for offset in [12, 16] {
                b.load(LDX_H, 0, 6, offset);
                if b.host_broadcasts.is_some() {
                    b.jump(JEQ_K, 0, 0, u16::from_be(0xa9fe) as i32, targets.pass);
                }
                b.jump(
                    JEQ_K,
                    0,
                    0,
                    u16::from_be((honk_ebpf_common::DAE0_IPV4_NET >> 16) as u16) as i32,
                    if b.auxiliary.is_some() {
                        targets.pass
                    } else {
                        targets.drop
                    },
                );
            }
            if b.auxiliary.is_some() {
                special_ipv4(b, broadcasts, targets.pass);
                if let Some(root) = b.host_broadcasts {
                    // Preserve the checked IHL and reload the saved next protocol
                    // after the lookup clobbers argument registers.
                    b.mov(8, 2);
                    b.word(INDEX, 0);
                    b.lookup(root, INDEX);
                    b.jump(JEQ_K, 0, 0, 0, bad);
                    b.mov(1, 0);
                    b.address(2, key::DST + 12);
                    b.helper(1);
                    b.jump(JNE_K, 0, 0, 0, targets.pass);
                    b.mov(2, 8);
                    b.load(LDX_W, 5, 10, key::PROTO);
                }
            }
        }
        b.load(LDX_H, 0, 6, 6);
        b.emit(BE16, 0, 0, 0, 16);
        b.jump(JSET_K, 0, 0, 0x8000, bad);
        b.mov(1, 0);
        b.emit(AND_K, 1, 0, 0, 0x1fff);
        let first = b.target();
        b.jump(JEQ_K, 1, 0, 0, first);
        b.word(state, 2);
        b.goto(targets.later);
        b.bind(first);
        let whole = b.target();
        b.jump(JSET_K, 0, 0, 0x2000, whole);
        let unfragmented = b.target();
        b.goto(unfragmented);
        b.bind(whole);
        b.word(state, 1);
        b.bind(unfragmented);
        if !quote && b.auxiliary.is_none() {
            special_ipv4(b, broadcasts, targets.pass);
        }
        b.advance_cursor(2, bad);
        b.goto(targets.done);
    }
}

fn check_packet_length(b: &mut GatewayBuilder, bad: Target) {
    b.load(LDX_W, 1, 10, FULL_LEN);
    b.load(LDX_W, 4, 10, L2_LEN);
    b.emit(SUB_X, 1, 4, 0, 0);
    if b.auxiliary.is_some() {
        b.jump(JNE_X, 0, 1, 0, bad);
    } else {
        b.jump(JGT_X, 0, 1, 0, bad);
    }
}

fn refresh_hold(b: &mut GatewayBuilder, done: Target) {
    b.mov(8, 0);
    b.helper(5);
    b.mov(2, 0);
    b.load(LDX_DW, 0, 8, 8);
    b.jump(JLE_X, 2, 0, 0, done);
    b.mov(1, 2);
    b.emit(SUB_X, 1, 0, 0, 0);
    b.jump(JLE_K, 1, 0, HOLD_REFRESH_NS as i32, done);
    b.emit(ATOMIC_ADD_DW, 8, 2, 8, CMPXCHG);
    b.goto(done);
}

#[derive(Clone, Copy)]
struct CtCalls {
    lookup: u32,
    release: u32,
    lookup_offset: i16,
    release_offset: i16,
}

#[derive(Clone, Copy)]
struct GatewayCt {
    funcs: CtCalls,
    tcp_state: i16,
}

fn conntrack(
    b: &mut GatewayBuilder,
    ct: GatewayCt,
    miss: Target,
    error: Target,
    original: Target,
    reply: Target,
) {
    lookup_conntrack(b, ct.funcs, false);
    let missing = b.target();
    b.jump(JEQ_K, 0, 0, 0, missing);
    b.mov(1, 0);
    let [release, terminal] = b.targets();
    b.load(LDX_B, 2, 10, OPTS + 9);
    b.jump(JNE_K, 2, 0, 0, release);
    b.load(LDX_W, 3, 10, CT_OPEN_FLAGS);
    b.jump(JNE_K, 3, 0, 2, release);
    b.load(LDX_B, 3, 1, ct.tcp_state);
    b.jump(JEQ_K, 3, 0, TCP_TIME_WAIT, terminal);
    b.jump(JNE_K, 3, 0, TCP_CLOSE, release);
    b.bind(terminal);
    b.imm(2, 256); // Distinct from every direction byte returned by the kernel.
    b.bind(release);
    b.store(STX_W, 10, TUPLE, 2);
    b.emit(CALL, 0, 2, ct.funcs.release_offset, ct.funcs.release as i32);
    b.load(LDX_W, 0, 10, TUPLE);
    b.jump(JEQ_K, 0, 0, 256, miss);
    b.jump(JEQ_K, 0, 0, 0, original);
    b.jump(JEQ_K, 0, 0, 1, reply);
    b.goto(error);
    b.bind(missing);
    b.load(LDX_W, 0, 10, OPTS + 4);
    b.jump(JEQ32_K, 0, 0, -ENOENT, miss);
    b.goto(error);
}

fn lookup_conntrack(b: &mut GatewayBuilder, ct: CtCalls, reverse: bool) {
    b.zero(TUPLE, 36);
    b.zero(OPTS, 16);
    b.word(OPTS, -1);
    b.load(LDX_B, 0, 10, key::PROTO);
    b.store(STX_B, 10, OPTS + 8, 0);
    let [ipv6, ready] = b.targets();
    b.load(LDX_W, 0, 10, key::FAMILY);
    b.jump(JEQ_K, 0, 0, 6, ipv6);
    let (src, dst) = if reverse {
        (key::DST, key::SRC)
    } else {
        (key::SRC, key::DST)
    };
    b.copy(10, TUPLE, 10, src + 12, 4);
    b.copy(10, TUPLE + 4, 10, dst + 12, 4);
    copy_ct_ports(b, TUPLE + 8, reverse);
    b.imm(3, 12);
    b.goto(ready);
    b.bind(ipv6);
    b.copy(10, TUPLE, 10, src, 16);
    b.copy(10, TUPLE + 16, 10, dst, 16);
    copy_ct_ports(b, TUPLE + 32, reverse);
    b.imm(3, 36);
    b.bind(ready);
    b.mov(1, 9);
    b.address(2, TUPLE);
    b.address(4, OPTS);
    b.imm(5, 16);
    b.emit(CALL, 0, 2, ct.lookup_offset, ct.lookup as i32);
}

fn copy_ct_ports(b: &mut GatewayBuilder, output: i16, reverse: bool) {
    if reverse {
        for (from, to) in [(key::DPORT, 0), (key::SPORT, 2)] {
            b.load(LDX_H, 0, 10, from);
            b.store(STX_H, 10, output + to, 0);
        }
    } else {
        b.copy(10, output, 10, key::SPORT, 4);
    }
}

fn skip_incomplete_udp(b: &mut GatewayBuilder, miss: Target) {
    let eligible = b.target();
    b.load(LDX_W, 0, 10, FRAG_STATE);
    b.jump(JEQ_K, 0, 0, 0, eligible);
    b.load(LDX_B, 1, 10, key::PROTO);
    b.jump(JNE_K, 1, 0, 17, eligible);
    // Only an IPv6 atomic fragment header describes a complete fragmented-form datagram.
    b.jump(JNE_K, 0, 0, 4, miss);
    b.bind(eligible);
}

fn classify_route(
    b: &mut GatewayBuilder,
    replay: Option<Target>,
    d1_pass: Target,
    new_flow: Target,
    classify_bad: Target,
) {
    if let Some(replay) = replay {
        b.jump(JEQ_K, 0, 0, GATEWAY_ROUTE_NEED_DNS, replay);
    }
    b.emit(ST_DW, 8, 0, 0, 0);
    b.jump(JEQ_K, 0, 0, 1, d1_pass);
    b.jump(JEQ_K, 0, 0, 0, new_flow);
    b.jump(JEQ_K, 0, 0, GATEWAY_ROUTE_NEED_DNS, new_flow);
    b.goto(classify_bad);
}

fn dns_shadow(
    b: &mut GatewayBuilder,
    dns: DnsOperands,
    shadow_stats: Option<&MapOperands>,
    qualified: Option<Target>,
    new_flow: Target,
    bad: Target,
    stale: Target,
) {
    #[cfg(test)]
    b.mark("route.dns");
    // CT has released its reference; its tuple buffer is now private stack space for the DNS key.
    let miss = b.target();
    if qualified.is_some() {
        skip_incomplete_udp(b, miss);
    }
    emit_dns_epoch_index(b);
    b.lookup(dns.epochs, INDEX);
    b.jump(JEQ_K, 0, 0, 0, miss);
    b.read(Double, R1, R0.at(0));
    b.jump(JEQ_K, 1, 0, 0, miss);
    b.write(Double, fp(DNS_KEY), R1);
    b.copy(10, DNS_KEY + 8, 10, key::DST, 16);
    b.lookup(dns.facts, DNS_KEY);
    b.jump(JEQ_K, 0, 0, 0, miss);
    b.mov(1, 0);
    b.read(Double, R7, R1.at(0));
    b.copy(
        8,
        SCRATCH_OUTPUT + GATEWAY_DNS_BITMAP_OFFSET as i16,
        1,
        8,
        32,
    );
    // R7 is callee-saved and contains the copied deadline. Neither read borrows a hash row again.
    b.scratch_args();
    b.set(R3, GATEWAY_DNS_READY);
    b.route_call();
    release_dns_scratch(b, cfg!(target_arch = "aarch64"));
    if let Some(auxiliary) = b.auxiliary {
        auxiliary.after_policy(b, stale);
    }
    b.jump(JEQ_K, 0, 0, 0, new_flow);
    b.jump(JNE_K, 0, 0, 1, bad);
    // After the barrier only the invocation's stack, copied deadline, and independent epoch are live.
    emit_dns_epoch_index(b);
    b.lookup(dns.epochs, INDEX);
    b.jump(JEQ_K, 0, 0, 0, new_flow);
    b.read(Double, R0, R0.at(0));
    b.read(Double, R1, fp(DNS_KEY));
    b.jump(JNE_X, 0, 1, 0, new_flow);
    b.helper(5);
    b.jump(JLE_X, 7, 0, 0, new_flow);
    if let Some(qualified) = qualified {
        b.goto(qualified);
    } else {
        if let Some(maps) = shadow_stats {
            b.stat(maps, GatewayReason::WouldPassDns);
        }
        b.goto(new_flow);
    }
    b.bind(miss);
    b.emit(ST_DW, 8, 0, 0, 0);
    b.goto(new_flow);
}

fn routing_call(
    b: &mut GatewayBuilder,
    maps: &MapOperands,
    scratch: RawFd,
    classify_bad: Target,
    identity: Option<i16>,
) {
    b.stat(maps, GatewayReason::D1Evaluated);
    b.word(INDEX, 0);
    b.lookup(scratch, INDEX);
    b.jump(JEQ_K, 0, 0, 0, classify_bad);
    b.move_reg(R8, R0);
    b.imm(0, 0);
    b.imm(1, 1);
    b.emit(ATOMIC_ADD_DW, 8, 1, 0, CMPXCHG);
    b.jump(JNE_K, 0, 0, 0, classify_bad);
    // Only cold classification initializes the canonical input. The callee owns output initialization.
    for offset in (0..INPUT_BYTES as i16).step_by(4) {
        b.emit(ST_W, 8, 0, SCRATCH_INPUT + offset, 0);
    }
    b.copy(8, input::SRC, 10, key::SRC, 32);
    if b.auxiliary.is_none() {
        for half in 0..3 {
            b.read(Half, R0, fp(MAC + half * 2));
            b.write(Half, R8.at(input::MAC + half * 2), R0);
        }
    }
    if let Some(identity) = identity {
        b.copy(
            8,
            input::NAME,
            10,
            identity + 8,
            honk_ebpf_common::ROUTING_PROCESS_MAX_LEN as i16,
        );
        b.read(Byte, R0, fp(identity + 4));
        b.write(Word, R8.at(input::NAME_LEN), R0);
    }
    for (source, destination) in [(key::SPORT, input::SPORT), (key::DPORT, input::DPORT)] {
        b.read(Half, R0, fp(source));
        b.emit(BE16, 0, 0, 0, 16);
        b.write(Word, R8.at(destination), R0);
    }
    for (source, wire_first, first, other, destination) in [
        (
            key::PROTO,
            6,
            L4ProtoType::Tcp as i32,
            L4ProtoType::Udp as i32,
            input::PROTO,
        ),
        (
            key::FAMILY,
            4,
            IpVersionType::V4 as i32,
            IpVersionType::V6 as i32,
            input::FAMILY,
        ),
    ] {
        b.read(Word, R0, fp(source));
        b.set(R1, other);
        let converted = b.target();
        b.jump(JNE_K, 0, 0, wire_first, converted);
        b.set(R1, first);
        b.bind(converted);
        b.write(Word, R8.at(destination), R1);
    }
    b.read(Word, R0, fp(DSCP));
    b.write(Word, R8.at(input::DSCP), R0);
    b.lookup(maps.mode_flags, INDEX);
    let flags_present = b.target();
    b.jump(JNE_K, 0, 0, 0, flags_present);
    b.emit(ST_DW, 8, 0, 0, 0);
    b.goto(classify_bad);
    b.bind(flags_present);
    b.read(Word, R0, R0.at(0));
    b.emit(AND_K, 0, 0, 0, DATAPATH_FLAG_OFFLOAD_RULE_DIRECT as i32);
    let no_finality = b.target();
    let mac_flag = if b.auxiliary.is_none() {
        ROUTING_INPUT_MAC_PRESENT as i32
    } else {
        0
    };
    b.set(R1, mac_flag);
    b.jump(JEQ_K, 0, 0, 0, no_finality);
    b.emit(OR_K, 1, 0, 0, ROUTING_INPUT_ALLOW_DIRECT_FINALITY as i32);
    b.bind(no_finality);
    b.write(Word, R8.at(input::FLAGS), R1);
    emit_cold_route_call(b)
}

#[derive(Clone, Copy)]
enum Ingress<'a> {
    Xdp {
        ifindex: u32,
        broadcasts: &'a [Ipv4Addr],
        queues: u32,
        counters: RawFd,
        xsks: RawFd,
        data: bool,
        vlan_kfunc: Option<u32>,
    },
    Auxiliary {
        hook: auxiliary::Ingress,
        broadcasts: &'a [Ipv4Addr],
    },
}

// Raw numbers are encoded into instructions only; these types convey no FD authority.
struct MapOperands {
    realms: RawFd,
    local_root: RawFd,
    hold: RawFd,
    fragments: RawFd,
    stats: RawFd,
    scratch: RawFd,
    mode_flags: RawFd,
}

#[derive(Clone, Copy)]
struct DnsOperands {
    facts: RawFd,
    epochs: RawFd,
}

#[derive(Clone, Copy)]
struct GuardOperands {
    guards: RawFd,
    control: RawFd,
}

struct GatewayOperands<'a> {
    maps: &'a MapOperands,
    routing: &'a [bpf_insn],
    shadow: bool,
    dns: Option<DnsOperands>,
    arbitration: Option<GuardOperands>,
}

// Preserve the original label order across emission phases.
struct IngressTargets {
    drop: Target,
    bad: Target,
    unknown: Target,
    foreign: Target,
    pass: Target,
    xsk: Target,
    final_pass: Target,
    final_xsk: Target,
    ipv4: Target,
    ipv6: Target,
    parsed4: Target,
    parsed6: Target,
    parsed: Target,
    later: Target,
    transport: Target,
    quote: Target,
    quoted: Target,
    quote_unresolved: Target,
    held: Target,
    ct_miss: Target,
    ct_error: Target,
    ct_original: Target,
    ct_reply: Target,
    non_transport: Target,
    local: Target,
    non_syn: Target,
    d1: Target,
    d1_pass: Target,
    new_flow: Target,
    insert_failed: Target,
    fragment_miss: Target,
    fragment_pass: Target,
    fragment_xsk: Target,
    nd: Target,
}

impl IngressTargets {
    fn new(b: &mut GatewayBuilder) -> Self {
        Self {
            drop: b.target(),
            bad: b.target(),
            unknown: b.target(),
            foreign: b.target(),
            pass: b.target(),
            xsk: b.target(),
            final_pass: b.target(),
            final_xsk: b.target(),
            ipv4: b.target(),
            ipv6: b.target(),
            parsed4: b.target(),
            parsed6: b.target(),
            parsed: b.target(),
            later: b.target(),
            transport: b.target(),
            quote: b.target(),
            quoted: b.target(),
            quote_unresolved: b.target(),
            held: b.target(),
            ct_miss: b.target(),
            ct_error: b.target(),
            ct_original: b.target(),
            ct_reply: b.target(),
            non_transport: b.target(),
            local: b.target(),
            non_syn: b.target(),
            d1: b.target(),
            d1_pass: b.target(),
            new_flow: b.target(),
            insert_failed: b.target(),
            fragment_miss: b.target(),
            fragment_pass: b.target(),
            fragment_xsk: b.target(),
            nd: b.target(),
        }
    }
}

fn emit_ingress(
    ingress: Ingress<'_>,
    gateway: &GatewayOperands<'_>,
    gateway_ct: GatewayCt,
) -> Result<Program, AssemblyError> {
    let maps = gateway.maps;
    let mut b = GatewayBuilder::new();
    let (data, scratch, ipv4_broadcasts, auxiliary) = match ingress {
        Ingress::Xdp {
            data, broadcasts, ..
        } => (data, maps.scratch, broadcasts, None),
        Ingress::Auxiliary { hook, broadcasts } => (true, hook.scratch, broadcasts, Some(hook)),
    };
    b.auxiliary = auxiliary;
    let t = IngressTargets::new(&mut b);
    let owner = gateway
        .arbitration
        .map(|arb| ownership::Owner::new(&mut b, arb, gateway_ct));
    let ct = emit_parse(&mut b, &t, ingress, maps, ipv4_broadcasts, owner.is_some());
    emit_quote(&mut b, &t);
    emit_ownership(&mut b, &t, gateway, gateway_ct, ct, data, owner.as_ref());
    emit_classification(&mut b, &t, gateway, scratch, data, owner.as_ref());
    emit_new_flow(&mut b, &t, gateway, data, owner.as_ref());
    emit_fragments(&mut b, &t, maps);
    emit_terminal(&mut b, &t, ingress, maps, data);
    b.finish(gateway.routing, gateway.shadow)
}

fn emit_parse(
    b: &mut GatewayBuilder,
    t: &IngressTargets,
    ingress: Ingress<'_>,
    maps: &MapOperands,
    ipv4_broadcasts: &[Ipv4Addr],
    managed: bool,
) -> Target {
    #[cfg(test)]
    b.mark("ingress.parse");
    b.word(CT_OPEN_FLAGS, 0);
    b.mov(9, 1);
    match ingress {
        Ingress::Xdp {
            ifindex,
            vlan_kfunc,
            ..
        } => {
            b.program.flags = 1 << 5;
            if vlan_kfunc.is_some() {
                b.program.flags |= 1 << 6;
                b.program.ifindex = ifindex;
            }
            b.load(LDX_W, 0, 9, 12);
            b.jump(JNE32_K, 0, 0, ifindex as i32, t.unknown);
            b.mov(1, 9);
            b.helper(188); // Total XDP length includes SG payload; data_end bounds only headers.
            b.store(STX_W, 10, FULL_LEN, 0);
            layer2(b, ifindex, maps, vlan_kfunc, t.bad, t.unknown);
            b.jump(JEQ_K, 5, 0, 0x0806, t.non_transport);
        }
        Ingress::Auxiliary { hook, .. } => hook.prologue(b, t.foreign, t.unknown),
    }
    b.jump(JEQ_K, 5, 0, 0x0800, t.ipv4);
    b.jump(JEQ_K, 5, 0, 0x86dd, t.ipv6);
    if b.auxiliary.is_some() {
        b.goto(t.non_transport);
    } else {
        b.load(LDX_W, 0, 10, DSCP);
        b.jump(JNE_K, 0, 0, 0, t.non_transport);
        b.goto(t.drop);
    }
    for (label, done, v6) in [(t.ipv4, t.parsed4, false), (t.ipv6, t.parsed6, true)] {
        b.bind(label);
        parse_ip(
            b,
            false,
            v6,
            ipv4_broadcasts,
            &ParseTargets {
                bad: t.bad,
                later: t.later,
                done,
                pass: t.non_transport,
                drop: t.drop,
            },
        );
        b.bind(done);
        if !v6 {
            b.goto(t.parsed);
        }
    }
    if b.auxiliary.is_none() {
        b.load(LDX_B, 0, 10, key::DST);
        b.jump(JNE_K, 0, 0, 0xff, t.parsed);
        b.jump(JNE_K, 5, 0, 58, t.non_transport);
        b.prefix(2, REMAIN, t.bad);
        b.load(LDX_B, 0, 6, 0);
        b.jump(JLT_K, 0, 0, 133, t.non_transport);
        b.jump(JGT_K, 0, 0, 137, t.non_transport);
        b.goto(t.nd);
    }
    b.bind(t.parsed);
    b.store(STX_W, 10, key::PROTO, 5);
    b.jump(JEQ_K, 5, 0, 6, t.transport);
    b.jump(JEQ_K, 5, 0, 17, t.transport);
    let [icmp4, icmp6] = b.targets();
    b.load(LDX_W, 0, 10, key::FAMILY);
    b.jump(JEQ_K, 0, 0, 6, icmp6);
    b.jump(JNE_K, 5, 0, 1, t.non_transport);
    b.prefix(2, REMAIN, t.bad);
    b.load(LDX_B, 0, 6, 0);
    for kind in [3, 4, 11, 12] {
        b.jump(JEQ_K, 0, 0, kind, t.quote);
    }
    b.goto(t.non_transport);
    b.bind(icmp6);
    b.jump(JNE_K, 5, 0, 58, t.non_transport);
    b.prefix(2, REMAIN, t.bad);
    b.load(LDX_B, 0, 6, 0);
    b.jump(JLT_K, 0, 0, 1, t.non_transport);
    b.jump(JGT_K, 0, 0, 4, icmp4);
    b.goto(t.quote);
    b.bind(icmp4);
    b.jump(JLT_K, 0, 0, 133, t.non_transport);
    b.jump(JGT_K, 0, 0, 137, t.non_transport);
    b.bind(t.nd);
    b.load(LDX_W, 0, 10, HOP_LIMIT);
    b.jump(JNE_K, 0, 0, 255, t.bad);
    b.load(LDX_B, 0, 6, 1);
    b.jump(JNE_K, 0, 0, 0, t.bad);
    b.goto(t.non_transport);

    b.bind(t.transport);
    let [udp, ports] = b.targets();
    b.jump(JEQ_K, 5, 0, 17, udp);
    b.prefix(14, REMAIN, t.bad);
    b.load(LDX_B, 0, 6, 12);
    b.emit(RSH_K, 0, 0, 0, 4);
    b.jump(JLT_K, 0, 0, 5, t.bad);
    b.emit(LSH_K, 0, 0, 0, 2);
    b.load_remaining(1, REMAIN, t.bad);
    b.load(LDX_W, 2, 10, FRAG_STATE);
    let tcp_fragment = b.target();
    b.jump(JSET_K, 2, 0, 1, tcp_fragment);
    b.jump(JGT_X, 0, 1, 0, t.bad);
    b.bind(tcp_fragment);
    b.load(LDX_B, 0, 6, 13);
    b.store(STX_W, 10, TCP_FLAGS, 0);
    b.emit(AND_K, 0, 0, 0, 0x17);
    b.store(STX_W, 10, CT_OPEN_FLAGS, 0);
    b.goto(ports);
    b.bind(udp);
    b.prefix(8, REMAIN, t.bad);
    b.load(LDX_H, 0, 6, 4);
    b.emit(BE16, 0, 0, 0, 16);
    b.jump(JLT_K, 0, 0, 8, t.bad);
    b.load(LDX_W, 1, 10, FRAG_STATE);
    let udp_fragment = b.target();
    b.jump(JSET_K, 1, 0, 1, udp_fragment);
    b.load_remaining(1, REMAIN, t.bad);
    b.jump(JGT_X, 0, 1, 0, t.bad);
    b.bind(udp_fragment);
    b.bind(ports);
    b.copy(10, key::SPORT, 6, 0, 4);
    let hold_lookup = b.target();
    b.load(LDX_H, 0, 10, key::DPORT);
    b.jump(JEQ_K, 0, 0, u16::from_be(53) as i32, hold_lookup);
    b.load(LDX_W, 0, 10, key::FAMILY);
    b.store(STX_W, 10, LOCAL, 0);
    b.copy(10, LOCAL + 4, 10, key::DST, 16);
    b.word(INDEX, 0);
    b.lookup(maps.local_root, INDEX);
    b.jump(JEQ_K, 0, 0, 0, t.bad);
    b.mov(1, 0);
    b.address(2, LOCAL);
    b.helper(1);
    b.jump(JNE_K, 0, 0, 0, t.local);
    b.bind(hold_lookup);
    if !managed {
        b.lookup(maps.hold, KEY);
        b.jump(JNE_K, 0, 0, 0, t.held);
    }
    let ct = b.target();
    b.goto(ct);
    ct
}

fn emit_quote(b: &mut GatewayBuilder, t: &IngressTargets) {
    #[cfg(test)]
    b.mark("icmp.quote");
    b.bind(t.quote);
    b.prefix(8, REMAIN, t.quote_unresolved);
    b.load_remaining(0, REMAIN, t.quote_unresolved);
    b.add(0, -8);
    b.jump(JGT_K, 0, 0, 0xffff, t.quote_unresolved);
    b.emit(AND_K, 0, 0, 0, 0xffff);
    b.store(STX_W, 10, QUOTE_AVAILABLE, 0);
    b.jump(JLT_K, 0, 0, 1, t.quote_unresolved);
    b.imm(2, 8);
    b.advance_cursor(2, t.quote_unresolved);
    b.word(IS_QUOTE, 1);
    b.bound(1, t.quote_unresolved);
    b.load(LDX_B, 0, 6, 0);
    b.emit(AND_K, 0, 0, 0, 0xf0);
    let [inner4, inner6] = b.targets();
    b.jump(JEQ_K, 0, 0, 0x40, inner4);
    b.jump(JEQ_K, 0, 0, 0x60, inner6);
    b.goto(t.quote_unresolved);
    for (label, v6) in [(inner4, false), (inner6, true)] {
        b.bind(label);
        parse_ip(
            b,
            true,
            v6,
            &[],
            &ParseTargets {
                bad: t.quote_unresolved,
                later: t.quote_unresolved,
                done: t.quoted,
                pass: t.non_transport,
                drop: t.quote_unresolved,
            },
        );
    }
    b.bind(t.quoted);
    b.store(STX_W, 10, key::PROTO, 5);
    let quoted_transport = b.target();
    b.jump(JEQ_K, 5, 0, 6, quoted_transport);
    b.jump(JNE_K, 5, 0, 17, t.non_transport);
    b.bind(quoted_transport);
    b.prefix(4, INNER_REMAIN, t.quote_unresolved);
    b.load(LDX_H, 0, 6, 0);
    b.store(STX_H, 10, key::DPORT, 0);
    b.load(LDX_H, 0, 6, 2);
    b.store(STX_H, 10, key::SPORT, 0);
}

fn emit_ownership(
    b: &mut GatewayBuilder,
    t: &IngressTargets,
    gateway: &GatewayOperands<'_>,
    gateway_ct: GatewayCt,
    ct: Target,
    data: bool,
    owner: Option<&ownership::Owner>,
) {
    #[cfg(test)]
    b.mark("ownership.ct");
    let maps = gateway.maps;
    if let Some(owner) = owner {
        b.bind(ct);
        owner.observe(b, gateway, data, t.d1, t.pass, t.drop);
    } else {
        b.lookup(maps.hold, KEY);
        b.jump(JNE_K, 0, 0, 0, t.held);
        b.goto(ct);
        b.bind(ct);
        conntrack(
            b,
            gateway_ct,
            t.ct_miss,
            t.ct_error,
            t.ct_original,
            t.ct_reply,
        );
        b.bind(t.ct_miss);
        b.load(LDX_W, 0, 10, IS_QUOTE);
        b.jump(JNE_K, 0, 0, 0, t.quote_unresolved);
        b.load(LDX_B, 0, 10, key::PROTO);
        b.jump(JEQ_K, 0, 0, 17, t.d1);
        b.load(LDX_W, 0, 10, TCP_FLAGS);
        b.emit(AND_K, 0, 0, 0, 0x17);
        b.jump(JNE_K, 0, 0, 2, t.non_syn);
        b.goto(t.d1);
        b.bind(t.held);
        let refreshed = b.target();
        refresh_hold(b, refreshed);
        b.bind(refreshed);
        b.reason(GatewayReason::XskEndpointHold, t.xsk);
        b.bind(t.ct_original);
        b.reason(GatewayReason::PassCtOriginal, t.pass);
        b.bind(t.ct_reply);
        b.reason(GatewayReason::PassCtReply, t.pass);
        b.bind(t.ct_error);
        b.stat(maps, GatewayReason::CtLookupError);
        b.goto(t.drop);
        b.bind(t.non_syn);
        b.reason(GatewayReason::PassTcpNonSynMiss, t.pass);
    }
}

fn emit_classification(
    b: &mut GatewayBuilder,
    t: &IngressTargets,
    gateway: &GatewayOperands<'_>,
    scratch: RawFd,
    data: bool,
    owner: Option<&ownership::Owner>,
) {
    #[cfg(test)]
    b.mark("route.cold");
    let maps = gateway.maps;
    b.bind(t.d1);
    let classify_bad = owner.map_or(t.bad, |owner| owner.bad);
    let classify_stale = owner.and_then(|owner| owner.stale).unwrap_or(t.unknown);
    routing_call(b, maps, scratch, classify_bad, None);
    if let Some(auxiliary) = b.auxiliary {
        let [stale, active] = b.targets();
        auxiliary.after_policy(b, stale);
        b.goto(active);
        b.bind(stale);
        b.emit(ST_DW, 8, 0, 0, 0);
        b.goto(classify_stale);
        b.bind(active);
    }
    let replay = gateway.dns.map(|_| b.target());
    classify_route(b, replay, t.d1_pass, t.new_flow, classify_bad);
    b.bind(t.d1_pass);
    if let Some(owner) = owner {
        owner.static_pass(b);
    } else {
        b.reason(GatewayReason::PassD1, t.pass);
    }
    if let Some((dns, target)) = gateway.dns.zip(replay) {
        b.bind(target);
        let qualified = owner.filter(|_| data).map(|owner| owner.qualified);
        dns_shadow(
            b,
            dns,
            data.then_some(maps),
            qualified,
            t.new_flow,
            classify_bad,
            classify_stale,
        );
    }
}

fn emit_new_flow(
    b: &mut GatewayBuilder,
    t: &IngressTargets,
    gateway: &GatewayOperands<'_>,
    data: bool,
    owner: Option<&ownership::Owner>,
) {
    #[cfg(test)]
    b.mark("ownership.insert");
    let maps = gateway.maps;
    b.bind(t.new_flow);
    if let Some(owner) = owner {
        owner.finish(b, gateway, data, t.final_pass, t.drop);
    } else {
        if data {
            b.helper(5);
            b.store(STX_DW, 10, VALUE, 0);
            b.store(STX_DW, 10, VALUE + 8, 0);
            b.update(maps.hold, KEY, VALUE, 1);
            let inserted = b.target();
            b.jump(JEQ_K, 0, 0, 0, inserted);
            b.jump(JNE32_K, 0, 0, -EEXIST, t.insert_failed);
            b.lookup(maps.hold, KEY);
            b.jump(JEQ_K, 0, 0, 0, t.insert_failed);
            let raced = b.target();
            refresh_hold(b, raced);
            b.bind(raced);
            b.bind(inserted);
        }
        b.reason(GatewayReason::XskNewFlow, t.xsk);
        if data {
            b.bind(t.insert_failed);
            b.stat(maps, GatewayReason::HoldInsertFailed);
            b.goto(t.drop);
        }
    }
}

fn emit_fragments(b: &mut GatewayBuilder, t: &IngressTargets, maps: &MapOperands) {
    #[cfg(test)]
    b.mark("fragments");
    b.bind(t.later);
    b.lookup(maps.fragments, FRAGMENT);
    b.jump(JEQ_K, 0, 0, 0, t.fragment_miss);
    b.mov(8, 0);
    b.helper(5);
    b.load(LDX_DW, 1, 8, 8);
    b.jump(JLT_X, 0, 1, 0, t.fragment_miss);
    b.emit(SUB_X, 0, 1, 0, 0);
    b.constant(1, FRAGMENT_TTL_NS);
    b.jump(JGT_X, 0, 1, 0, t.fragment_miss);
    b.load(LDX_W, 0, 8, 0);
    b.jump(JEQ_K, 0, 0, VERDICT_PASS, t.fragment_pass);
    b.jump(JEQ_K, 0, 0, VERDICT_ENDPOINT, t.fragment_xsk);
    b.goto(t.fragment_miss);
    b.bind(t.fragment_pass);
    b.reason(GatewayReason::PassFragment, t.pass);
    b.bind(t.fragment_xsk);
    b.reason(GatewayReason::XskFragment, t.xsk);
    b.bind(t.fragment_miss);
    b.stat(maps, GatewayReason::FragmentMiss);
    b.goto(t.drop);
    b.bind(t.non_transport);
    b.reason(GatewayReason::PassNonTransport, t.pass);
    b.bind(t.local);
    b.reason(GatewayReason::PassLocal, t.pass);
    b.bind(t.quote_unresolved);
    if b.auxiliary.is_some() {
        b.stat(maps, GatewayReason::IcmpQuoteUnresolved);
        b.goto(t.drop);
    } else {
        b.reason(GatewayReason::IcmpQuoteUnresolved, t.xsk);
    }
    b.bind(t.bad);
    b.stat(maps, GatewayReason::UnclassifiableHeader);
    b.goto(t.drop);
    b.bind(t.unknown);
    b.stat(maps, GatewayReason::UnknownRealm);
    b.goto(t.drop);

    b.bind(t.pass);
    b.word(VERDICT, VERDICT_PASS);
    b.goto(t.final_pass);
    b.bind(t.xsk);
    b.word(VERDICT, VERDICT_ENDPOINT);
    b.goto(t.final_pass);
}

fn emit_terminal(
    b: &mut GatewayBuilder,
    t: &IngressTargets,
    ingress: Ingress<'_>,
    maps: &MapOperands,
    data: bool,
) {
    #[cfg(test)]
    b.mark("verdict");
    b.bind(t.final_pass);
    if let Some(auxiliary) = b.auxiliary {
        auxiliary.authorize(b, t.unknown, t.unknown);
        auxiliary::check_endpoint_gso(b, t.bad);
    }
    b.load(LDX_W, 0, 10, FRAG_STATE);
    let no_fragment = b.target();
    b.emit(AND_K, 0, 0, 0, 1);
    b.jump(JEQ_K, 0, 0, 0, no_fragment);
    b.load(LDX_W, 0, 10, VERDICT);
    b.store(STX_W, 10, VALUE, 0);
    b.word(VALUE + 4, 0);
    b.helper(5);
    b.store(STX_DW, 10, VALUE + 8, 0);
    b.update(maps.fragments, FRAGMENT, VALUE, 0);
    b.jump(JEQ_K, 0, 0, 0, no_fragment);
    b.stat(maps, GatewayReason::FragmentVerdictInsertFailed);
    b.bind(no_fragment);
    b.load(LDX_W, 0, 10, REASON);
    b.store(STX_W, 10, INDEX, 0);
    b.stat_index(maps.stats);
    b.load(LDX_W, 0, 10, VERDICT);
    b.jump(JNE_K, 0, 0, VERDICT_PASS, t.final_xsk);
    let native_action = if b.auxiliary.is_some() {
        auxiliary::TCX_NEXT
    } else {
        XDP_PASS
    };
    b.bind(t.foreign);
    b.imm(0, native_action);
    b.emit(EXIT, 0, 0, 0, 0);
    b.bind(t.final_xsk);
    match ingress {
        Ingress::Xdp {
            vlan_kfunc,
            queues,
            counters,
            xsks,
            ..
        } => {
            b.load(LDX_W, 8, 9, 16);
            b.jump(JGE_K, 8, 0, queues as i32, t.drop);
            if data && vlan_kfunc.is_some() {
                b.mov(1, 9);
                b.imm(2, -(METADATA_LEN as i32));
                b.helper(54);
                let [metadata_failed, metadata_ready] = b.targets();
                b.jump(JNE_K, 0, 0, 0, metadata_failed);
                b.load(LDX_W, 6, 9, 8);
                b.load(LDX_W, 7, 9, 0);
                b.bound(METADATA_LEN as i32, metadata_failed);
                b.copy(6, 0, 10, META, METADATA_LEN as i16);
                b.goto(metadata_ready);
                b.bind(metadata_failed);
                b.word(INDEX, (queues + 3) as i32);
                b.stat_index(counters);
                b.goto(t.drop);
                b.bind(metadata_ready);
            }
            b.store(STX_W, 10, INDEX, 8);
            b.stat_index(counters);
            if data {
                b.map(1, xsks);
                b.mov(2, 8);
                b.imm(3, XDP_DROP);
                b.helper(51);
                b.emit(EXIT, 0, 0, 0, 0);
            }
        }
        Ingress::Auxiliary { .. } => auxiliary::Ingress::redirect(b),
    }
    b.bind(t.drop);
    let drop_action = if b.auxiliary.is_some() {
        auxiliary::TCX_DROP
    } else {
        XDP_DROP
    };
    b.imm(0, drop_action);
    b.emit(EXIT, 0, 0, 0, 0);
}

#[cfg(test)]
mod finish_tests;

#[cfg(all(
    test,
    target_endian = "little",
    any(target_arch = "aarch64", target_arch = "x86_64")
))]
mod ingress_tests;

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_endian = "little")]
    fn epoch_index_matches_all_canonical_address_words() {
        use honk_ebpf_common::xdp_gateway::{LocalAddressKey, gateway_dns_epoch_shard};
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        let mut b = GatewayBuilder::new();
        emit_dns_epoch_index(&mut b);
        assert_eq!(b.program.insns.len(), 18);
        assert!(b.program.insns.iter().all(|i| matches!(
            i.code,
            LDX_W | XOR32_X | MOV32_X | RSH32_K | AND32_K | STX_W
        )));
        b.emit(EXIT, 0, 0, 0, 0);
        let addresses = (0..128u8).flat_map(|i| {
            let v4 = Ipv4Addr::new(198, 51, i, i.wrapping_mul(53));
            let v6 = Ipv6Addr::from(std::array::from_fn::<_, 16, _>(|j| {
                i.rotate_left((j % 8) as u32).wrapping_add((17 * j) as u8)
            }));
            [IpAddr::V4(v4), v4.to_ipv6_mapped().into(), v6.into()]
        });
        let single_word = (0..4).map(|word| {
            let mut addr = Ipv6Addr::LOCALHOST.octets();
            addr[word * 4] = 1;
            IpAddr::V6(addr.into())
        });
        for ip in addresses
            .chain([IpAddr::V6(Ipv6Addr::LOCALHOST)])
            .chain(single_word)
        {
            let addr = LocalAddressKey::from(ip).address;
            let mut frame = [0xa5; 512];
            let pos = |offset: i16| (512 + i32::from(offset)) as usize;
            frame[pos(KEY + 24)..pos(KEY + 40)].copy_from_slice(&addr);
            let mut expected = frame;
            expected[pos(INDEX)..pos(INDEX) + 4]
                .copy_from_slice(&gateway_dns_epoch_shard(&addr).to_le_bytes());
            let mut regs = std::array::from_fn(|r| u64::MAX - r as u64);
            regs[10] = 512;
            let saved = regs;
            auxiliary::tests::execute(&b, &mut regs, &mut frame, (&[], 0, false, 0, None, 0));
            assert_eq!(frame, expected);
            assert_eq!(regs[2..], saved[2..]);
        }
    }

    #[test]
    #[cfg(target_endian = "little")]
    fn wan_need_dns_reaches_new_flow() {
        for with_maps in [false, true] {
            let mut b = GatewayBuilder::new();
            let [endpoint, direct, bad, replay] = b.targets();
            classify_route(&mut b, with_maps.then_some(replay), direct, endpoint, bad);
            for (v, t) in [endpoint, direct, bad, replay].into_iter().enumerate() {
                b.bind(t);
                b.imm(0, v as i32);
                b.emit(EXIT, 0, 0, 0, 0);
            }
            for (decision, expected) in [
                (0, 0),
                (1, 1),
                (2, if with_maps { 3 } else { 0 }),
                (3, 2),
                (-1, 2),
            ] {
                let mut regs = [0; 11];
                regs[0] = decision as u64;
                regs[10] = 512;
                let mut frame = [0xa5; 512];
                let (action, _) = auxiliary::tests::execute(
                    &b,
                    &mut regs,
                    &mut frame,
                    (&[], 0, false, 0, None, 0),
                );
                assert_eq!(action, expected, "with_maps={with_maps}, route={decision}");
                assert_eq!(frame[..8], if expected == 3 { [0xa5; 8] } else { [0; 8] });
            }
        }
    }

    #[test]
    #[cfg(target_endian = "little")]
    fn terminal_state_only_reclassifies_opening_tcp_in_the_original_direction() {
        let funcs = ConntrackKfuncs {
            lookup: 91,
            release: 92,
            lookup_offset: 1,
            release_offset: 1,
            btf: None,
        };
        let ct = GatewayCt {
            funcs: (&funcs).into(),
            tcp_state: 37,
        };
        let mut b = GatewayBuilder::new();
        let [miss, error, original, reply] = b.targets();
        conntrack(&mut b, ct, miss, error, original, reply);
        for (code, target) in [miss, error, original, reply].into_iter().enumerate() {
            b.bind(target);
            b.imm(0, code as i32);
            b.emit(EXIT, 0, 0, 0, 0);
        }
        let after_lookup = b.program.insns.iter().position(|i| i.code == CALL).unwrap() + 1;
        for direction in [0, 1, 2, 255] {
            for flags in [0, 2, 0x10, 0x12] {
                for state in 0..=9 {
                    let mut regs = [0i32; 11];
                    regs[0] = 1;
                    let (mut pc, mut releases, mut saved) = (after_lookup, 0, None);
                    loop {
                        let i = b.program.insns[pc];
                        let (dst, src) = (usize::from(i.regs & 15), usize::from(i.regs >> 4));
                        let branch = match i.code {
                            JEQ_K => regs[dst] == i.imm,
                            JNE_K => regs[dst] != i.imm,
                            JA => true,
                            MOV_K => {
                                regs[dst] = i.imm;
                                false
                            }
                            MOV_X => {
                                regs[dst] = regs[src];
                                false
                            }
                            LDX_B if src == 10 && i.off == OPTS + 9 => {
                                regs[dst] = direction;
                                false
                            }
                            LDX_W if src == 10 && i.off == CT_OPEN_FLAGS => {
                                regs[dst] = flags;
                                false
                            }
                            LDX_B if src == 1 && i.off == ct.tcp_state => {
                                assert_eq!((regs[src], releases, direction, flags), (1, 0, 0, 2));
                                regs[dst] = state;
                                false
                            }
                            STX_W if dst == 10 && i.off == TUPLE => {
                                saved = Some(regs[src]);
                                false
                            }
                            LDX_W if src == 10 && i.off == TUPLE => {
                                regs[dst] = saved.unwrap();
                                false
                            }
                            CALL if i.imm == funcs.release as i32 => {
                                assert_eq!(regs[1], 1);
                                releases += 1;
                                regs[..6].fill(-1);
                                false
                            }
                            EXIT => break,
                            _ => panic!("unexpected CT decision instruction {i:?}"),
                        };
                        pc = if branch {
                            let (_, target) = b.jumps.iter().find(|(at, _)| *at == pc).unwrap();
                            b.labels[target.0].unwrap()
                        } else {
                            pc + 1
                        };
                    }
                    let expected = match direction {
                        0 if flags == 2 && matches!(state, 7 | 8) => 0,
                        0 => 2,
                        1 => 3,
                        _ => 1,
                    };
                    assert_eq!((regs[0], releases), (expected, 1));
                }
            }
        }
    }

    #[test]
    fn conntrack_calls_keep_independent_module_offsets() {
        for (lookup_offset, release_offset) in [(0, 1), (1, 0)] {
            let ct = ConntrackKfuncs {
                lookup: 713,
                release: 729,
                lookup_offset,
                release_offset,
                btf: Some(std::fs::File::open("/dev/null").unwrap().into()),
            };
            let mut b = GatewayBuilder::new();
            let [miss, error, original, reply] = b.targets();
            conntrack(
                &mut b,
                GatewayCt {
                    funcs: (&ct).into(),
                    tcp_state: 16,
                },
                miss,
                error,
                original,
                reply,
            );
            let calls: Vec<_> = b
                .program
                .insns
                .iter()
                .filter(|instruction| instruction.code == CALL)
                .map(|instruction| (instruction.imm, instruction.off))
                .collect();
            assert_eq!(calls, [(713, lookup_offset), (729, release_offset)]);
        }
    }
}
