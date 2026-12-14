//! Structural checks only. Linux retains and checks referenced maps separately.
use super::encoding::{CALL, EXIT, LD_MAP};
use aya_obj::generated::bpf_insn;

pub(super) const MAX_INSNS: usize = 1_000_000;

pub(super) fn validate_routing(routing: &[bpf_insn]) -> Result<(), &'static str> {
    if routing.is_empty() || routing.len() > MAX_INSNS {
        return Err("invalid gateway routing instruction count");
    }
    let mut at = 0;
    while let Some(i) = routing.get(at) {
        if i.dst_reg() > 10 || i.src_reg() > 10 {
            return Err("invalid gateway routing register");
        }
        if i.code == LD_MAP {
            if routing.get(at + 1).is_none_or(|high| high.code != 0)
                || i.src_reg() > 2
                || (i.src_reg() != 0 && i.imm < 0)
            {
                return Err("invalid gateway routing immediate");
            }
            at += 1;
        } else if i.code == CALL {
            if i.src_reg() != 0 || i.off != 0 || i.imm != 1 {
                return Err("gateway routing may only call map lookup helpers");
            }
        } else if matches!(i.code & 7, 5 | 6) && i.code != EXIT {
            let target = (at + 1)
                .checked_add_signed(isize::from(i.off))
                .and_then(|t| routing.get(t));
            if target.is_none_or(|i| i.code == 0) {
                return Err("invalid gateway branch target");
            }
        }
        at += 1;
    }
    Ok(())
}
