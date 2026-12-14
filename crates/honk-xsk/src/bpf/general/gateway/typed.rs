//! Typed operations for routing ABI transfers. FP is an address base, never a destination.
use super::*;
#[derive(Clone, Copy)]
#[repr(u8)]
pub(super) enum Reg {
    R0,
    R1,
    R2,
    R3,
    R7 = 7,
    R8,
}
#[derive(Clone, Copy)]
pub(super) enum Width {
    Byte,
    Half,
    Word,
    Double,
}
pub(super) struct Address(u8, i16);
pub(super) const fn fp(offset: i16) -> Address {
    Address(10, offset)
}
impl Reg {
    pub(super) const fn at(self, offset: i16) -> Address {
        Address(self as u8, offset)
    }
}
impl GatewayBuilder {
    pub(super) fn read(&mut self, width: Width, dst: Reg, from: Address) {
        use Width::*;
        let code = match width {
            Byte => LDX_B,
            Half => LDX_H,
            Word => LDX_W,
            Double => LDX_DW,
        };
        self.load(code, dst as u8, from.0, from.1);
    }
    pub(super) fn write(&mut self, width: Width, to: Address, src: Reg) {
        use Width::*;
        let code = match width {
            Byte => STX_B,
            Half => STX_H,
            Word => STX_W,
            Double => STX_DW,
        };
        self.store(code, to.0, to.1, src as u8);
    }
    pub(super) fn set(&mut self, dst: Reg, imm: i32) {
        self.imm(dst as u8, imm);
    }
    pub(super) fn move_reg(&mut self, dst: Reg, src: Reg) {
        self.mov(dst as u8, src as u8);
    }
}
