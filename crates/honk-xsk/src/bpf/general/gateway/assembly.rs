//! Finalize the instruction stream without deciding whether a failed load may degrade.
use super::emit::{SCRATCH_INPUT, SCRATCH_OUTPUT};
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

#[derive(Clone, Copy)]
pub(super) struct Target(pub(super) usize);

pub(super) struct GatewayBuilder {
    pub(super) program: Program,
    pub(super) labels: Vec<Option<usize>>,
    pub(super) jumps: Vec<(usize, Target)>,
    // At most one cold classification and one DNS replay. Overflow is reported
    // at finish, after the same count and routing checks as other bad calls.
    calls: [usize; 2],
    call_count: usize,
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

    pub(super) fn bind(&mut self, target: Target) {
        self.labels[target.0] = Some(self.program.insns.len());
    }

    pub(super) fn route_call(&mut self) {
        let pc = self.emit(CALL, 0, 1, 0, 0);
        if let Some(slot) = self.calls.get_mut(self.call_count) {
            *slot = pc;
        }
        self.call_count += 1;
    }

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
        self.program.insns.extend(
            routing
                .iter()
                .map(|i| Insn::new(i.code, i.dst_reg(), i.src_reg(), i.off, i.imm)),
        );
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
