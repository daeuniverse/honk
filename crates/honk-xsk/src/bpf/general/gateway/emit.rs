//! Gateway fragments that need only instruction slots and pending branches.
use super::*;

#[cfg(all(test, target_endian = "little"))]
mod tests;

pub(super) const SCRATCH_INPUT: i16 = 8;
pub(super) const SCRATCH_OUTPUT: i16 = 136;
pub(super) const XCHG: i32 = 0xe1;

impl GatewayBuilder {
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

    pub(super) fn load(&mut self, code: u8, dst: u8, base: u8, offset: i16) {
        self.emit(code, dst, base, offset, 0);
    }
    pub(super) fn store(&mut self, code: u8, base: u8, offset: i16, src: u8) {
        self.emit(code, base, src, offset, 0);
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
        self.mov(1, 8);
        self.add(1, i32::from(SCRATCH_INPUT));
        self.mov(2, 8);
        self.add(2, i32::from(SCRATCH_OUTPUT));
    }
    pub(super) fn address(&mut self, dst: u8, offset: i16) {
        self.mov(dst, 10);
        self.add(dst, i32::from(offset));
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
    b.load(LDX_W, 0, 10, key::DST);
    for offset in [4, 8, 12] {
        b.load(LDX_W, 1, 10, key::DST + offset);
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
