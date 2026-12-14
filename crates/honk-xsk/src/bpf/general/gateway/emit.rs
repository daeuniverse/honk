//! Gateway fragments that need only instruction slots and pending branches.
use std::net::Ipv4Addr;

use super::{
    key,
    typed::{Reg::*, Width::Word, fp},
};
use crate::bpf::encoding::*;

#[cfg(all(test, target_endian = "little"))]
mod tests;

pub(super) const KEY: i16 = -64;
pub(super) const INDEX: i16 = -164;
pub(super) const REMAIN: i16 = -248;
pub(super) const DSCP: i16 = -252;
pub(super) const TCP_FLAGS: i16 = -256;
pub(super) const EXT_BYTES: i16 = -260;
pub(super) const L2_LEN: i16 = -264;
pub(super) const FULL_LEN: i16 = -268;
pub(super) const IS_QUOTE: i16 = -272;
pub(super) const HOP_LIMIT: i16 = -276;
pub(super) const INNER_FRAG: i16 = -308;
pub(super) const INNER_REMAIN: i16 = -312;
pub(super) const QUOTE_AVAILABLE: i16 = -320;
pub(super) const CURSOR: i16 = -316;
pub(super) const SCRATCH_INPUT: i16 = 8;
pub(super) const SCRATCH_OUTPUT: i16 = 136;
pub(super) const XCHG: i32 = 0xe1;

#[derive(Clone, Copy)]
pub(super) struct Target(pub(super) usize);

pub(super) struct GatewayBuilder {
    pub(super) program: Program,
    pub(super) labels: Vec<Option<usize>>,
    pub(super) jumps: Vec<(usize, Target)>,
    // At most one cold classification and one DNS replay. Overflow is reported
    // at finish, after the same count and routing checks as other bad calls.
    pub(super) calls: [usize; 2],
    pub(super) call_count: usize,
    pub(super) auxiliary: Option<super::auxiliary::Ingress>,
    pub(super) host_broadcasts: Option<std::os::fd::RawFd>,
}

impl GatewayBuilder {
    pub(super) fn new() -> Self {
        Self {
            program: Program::new(),
            labels: Vec::new(),
            jumps: Vec::new(),
            calls: [0; 2],
            call_count: 0,
            auxiliary: None,
            host_broadcasts: None,
        }
    }

    #[cfg(test)]
    pub(super) fn mark(&mut self, region: &'static str) {
        let pc = self.program.insns.len();
        if let Some(last) = self.program.regions.last_mut()
            && last.0 == pc
        {
            last.1 = region;
        } else {
            self.program.regions.push((pc, region));
        }
    }

    pub(super) fn emit(&mut self, code: u8, dst: u8, src: u8, off: i16, imm: i32) -> usize {
        let at = self.program.insns.len();
        self.program.insns.push(Insn::new(code, dst, src, off, imm));
        at
    }

    pub(super) fn target(&mut self) -> Target {
        let target = Target(self.labels.len());
        self.labels.push(None);
        target
    }

    pub(super) fn targets<const N: usize>(&mut self) -> [Target; N] {
        std::array::from_fn(|_| self.target())
    }

    pub(super) fn jump(&mut self, code: u8, dst: u8, src: u8, imm: i32, target: Target) {
        let at = self.emit(code, dst, src, 0, imm);
        self.jumps.push((at, target));
    }

    pub(super) fn load(&mut self, code: u8, dst: u8, base: u8, offset: i16) {
        self.emit(code, dst, base, offset, 0);
    }
    pub(super) fn store(&mut self, code: u8, base: u8, offset: i16, src: u8) {
        self.emit(code, base, src, offset, 0);
    }

    pub(super) fn bind(&mut self, target: Target) {
        self.labels[target.0] = Some(self.program.insns.len());
    }

    pub(super) fn goto(&mut self, target: Target) {
        self.jump(JA, 0, 0, 0, target);
    }
    pub(super) fn mov(&mut self, dst: u8, src: u8) {
        self.emit(MOV_X, dst, src, 0, 0);
    }
    pub(super) fn imm(&mut self, dst: u8, value: i32) {
        self.emit(MOV_K, dst, 0, 0, value);
    }
    pub(super) fn add(&mut self, dst: u8, value: i32) {
        self.emit(ADD_K, dst, 0, 0, value);
    }
    pub(super) fn word(&mut self, offset: i16, value: i32) {
        self.emit(ST_W, 10, 0, offset, value);
    }
    pub(super) fn scratch_args(&mut self) {
        self.move_reg(R1, R8);
        self.add(1, i32::from(SCRATCH_INPUT));
        self.move_reg(R2, R8);
        self.add(2, i32::from(SCRATCH_OUTPUT));
    }
    pub(super) fn address(&mut self, dst: u8, offset: i16) {
        self.mov(dst, 10);
        self.add(dst, i32::from(offset));
    }
    pub(super) fn route_call(&mut self) {
        let pc = self.emit(CALL, 0, 1, 0, 0);
        if let Some(slot) = self.calls.get_mut(self.call_count) {
            *slot = pc;
        }
        self.call_count += 1;
    }
    pub(super) fn helper(&mut self, id: i32) {
        self.emit(CALL, 0, 0, 0, id);
    }
    pub(super) fn constant(&mut self, dst: u8, value: u64) {
        self.emit(LD_MAP, dst, 0, 0, value as u32 as i32);
        self.emit(0, 0, 0, 0, (value >> 32) as u32 as i32);
    }
    pub(super) fn copy(&mut self, dst: u8, dst_offset: i16, src: u8, src_offset: i16, bytes: i16) {
        for word in (0..bytes).step_by(4) {
            self.load(LDX_W, 0, src, src_offset + word);
            self.store(STX_W, dst, dst_offset + word, 0);
        }
    }
    pub(super) fn zero(&mut self, offset: i16, bytes: i16) {
        for word in (0..bytes).step_by(4) {
            self.word(offset + word, 0);
        }
    }
}

pub(super) fn special_ipv4(b: &mut GatewayBuilder, broadcasts: &[Ipv4Addr], pass: Target) {
    b.load(LDX_W, 0, 6, 16);
    b.jump(JEQ_K, 0, 0, 0, pass);
    b.jump(JEQ32_K, 0, 0, -1, pass);
    for address in broadcasts {
        b.jump(
            JEQ32_K,
            0,
            0,
            u32::from_ne_bytes(address.octets()) as i32,
            pass,
        );
    }
    b.load(LDX_B, 0, 6, 16);
    b.emit(AND_K, 0, 0, 0, 0xf0);
    b.jump(JEQ_K, 0, 0, 0xe0, pass);
}

pub(super) fn emit_dns_epoch_index(b: &mut GatewayBuilder) {
    b.read(Word, R0, fp(key::DST));
    for offset in [4, 8, 12] {
        b.read(Word, R1, fp(key::DST + offset));
        b.emit(XOR32_X, 0, 1, 0, 0);
    }
    for shift in [16, 8, 6] {
        b.emit(MOV32_X, 1, 0, 0, 0);
        b.emit(RSH32_K, 1, 0, 0, shift);
        b.emit(XOR32_X, 0, 1, 0, 0);
    }
    b.emit(AND32_K, 0, 0, 0, 63);
    b.write(Word, fp(INDEX), R0);
}

pub(super) fn emit_cold_route_call(b: &mut GatewayBuilder) {
    // Discard parser history before calling route(input, output, ready = 0).
    for slot in [
        REMAIN,
        EXT_BYTES,
        L2_LEN,
        FULL_LEN,
        IS_QUOTE,
        HOP_LIMIT,
        TCP_FLAGS,
        DSCP,
        INNER_FRAG,
        INNER_REMAIN,
        QUOTE_AVAILABLE,
        CURSOR,
    ] {
        b.word(slot, 0);
    }
    for register in 0..=7 {
        b.imm(register, 0);
    }
    b.scratch_args();
    b.route_call();
}

pub(super) fn release_dns_scratch(b: &mut GatewayBuilder, double_exchange: bool) {
    b.imm(1, 0);
    if double_exchange {
        // Hold busy across both exchanges. XCHG returns the old value in its source register.
        b.imm(2, 1);
        b.emit(ATOMIC_ADD_DW, 8, 2, 0, XCHG);
    }
    b.emit(ATOMIC_ADD_DW, 8, 1, 0, XCHG);
}
