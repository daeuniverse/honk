//! Finalize the instruction stream without deciding whether a failed load may degrade.
use super::emit::{GatewayBuilder, SCRATCH_INPUT, SCRATCH_OUTPUT};
use crate::bpf::encoding::{CALL, Insn, Program, RoutingSubprog};
use crate::bpf::routing::{MAX_INSNS, validate_routing};
use aya_obj::generated::bpf_insn;

pub(super) const INPUT_BYTES: u32 = (SCRATCH_OUTPUT - SCRATCH_INPUT) as u32;
pub(super) const OUTPUT_BYTES: u32 = (size_of::<[u64; 64]>() - SCRATCH_OUTPUT as usize) as u32;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum AssemblyError {
    Invalid(&'static str),
    Budget(&'static str),
}

impl GatewayBuilder {
    pub(super) fn finish(
        mut self,
        routing: &[bpf_insn],
        shadow: bool,
    ) -> Result<Program, AssemblyError> {
        let start = self.program.insns.len();
        let count = start
            .checked_add(routing.len())
            .filter(|n| *n <= MAX_INSNS)
            .ok_or(AssemblyError::Budget(
                "gateway instruction count exceeds limit",
            ))?;
        if start == 0 {
            return Err(AssemblyError::Invalid("missing gateway wrapper"));
        }
        validate_routing(routing).map_err(AssemblyError::Invalid)?;
        let calls = self
            .calls
            .get(..self.call_count)
            .ok_or(AssemblyError::Invalid("invalid gateway routing call"))?;
        for &call in calls {
            let insn = self
                .program
                .insns
                .get_mut(call)
                .filter(|i| **i == Insn::new(CALL, 0, 1, 0, 0))
                .ok_or(AssemblyError::Invalid("invalid gateway routing call"))?;
            insn.imm = (start - call - 1) as i32;
        }
        #[cfg(test)]
        self.mark("route.body");
        for instruction in routing {
            self.program.insns.push(Insn::new(
                instruction.code,
                instruction.dst_reg(),
                instruction.src_reg(),
                instruction.off,
                instruction.imm,
            ));
        }
        for (at, target) in self.jumps {
            let target = self
                .labels
                .get(target.0)
                .and_then(|value| *value)
                .ok_or(AssemblyError::Invalid("unresolved gateway branch"))?;
            self.program.insns[at].off = i16::try_from(target as i64 - at as i64 - 1)
                .map_err(|_| AssemblyError::Budget("gateway branch exceeds i16"))?;
        }
        self.program.len = count;
        self.program.dns_shadow = shadow;
        self.program.routing_subprog = Some(RoutingSubprog {
            insn_off: start as u32,
            input_size: INPUT_BYTES,
            output_size: OUTPUT_BYTES,
        });
        Ok(self.program)
    }
}
