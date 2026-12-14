//! Gateway fragments that need only instruction slots and pending branches.
use std::net::Ipv4Addr;

use crate::bpf::encoding::*;

#[cfg(all(test, target_endian = "little"))]
mod tests;

pub(super) const KEY: i16 = -64;
pub(super) const INDEX: i16 = -164;

#[derive(Clone, Copy)]
pub(super) struct Target(pub(super) usize);

pub(super) struct GatewayBuilder {
    pub(super) program: Program,
    pub(super) labels: Vec<Option<usize>>,
    pub(super) jumps: Vec<(usize, Target)>,
    #[cfg(target_os = "linux")]
    pub(super) auxiliary: Option<super::auxiliary::Ingress>,
    #[cfg(target_os = "linux")]
    pub(super) host_broadcasts: Option<std::os::fd::RawFd>,
}

impl GatewayBuilder {
    pub(super) fn new() -> Self {
        Self {
            program: Program::new(),
            labels: Vec::new(),
            jumps: Vec::new(),
            #[cfg(target_os = "linux")]
            auxiliary: None,
            #[cfg(target_os = "linux")]
            host_broadcasts: None,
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
    b.load(LDX_W, 0, 10, KEY + 24);
    for offset in [28, 32, 36] {
        b.load(LDX_W, 1, 10, KEY + offset);
        b.emit(XOR32_X, 0, 1, 0, 0);
    }
    for shift in [16, 8, 6] {
        b.emit(MOV32_X, 1, 0, 0, 0);
        b.emit(RSH32_K, 1, 0, 0, shift);
        b.emit(XOR32_X, 0, 1, 0, 0);
    }
    b.emit(AND32_K, 0, 0, 0, 63);
    b.store(STX_W, 10, INDEX, 0);
}
