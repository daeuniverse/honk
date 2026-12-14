use super::assembly::AssemblyError;
use super::emit::{GatewayBuilder, emit_cold_route_call, release_dns_scratch};
use crate::bpf::encoding::*;
use aya_obj::generated::bpf_insn;

fn raw(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> bpf_insn {
    bpf_insn {
        code,
        _bitfield_1: bpf_insn::new_bitfield_1(dst, src),
        off,
        imm,
    }
}

fn invalid(
    mut b: GatewayBuilder,
    routing: &[bpf_insn],
    shadow: bool,
    calls: &[usize],
    message: &'static str,
) {
    b.calls[..calls.len()].copy_from_slice(calls);
    b.call_count = calls.len();
    let error = b
        .finish(routing, shadow)
        .err()
        .expect("invalid assembly accepted");
    assert_eq!(error, AssemblyError::Invalid(message));
}

#[test]
fn patches_calls_branches_and_routing_suffix() {
    // A scalar LD_IMM64, never a map FD. Both slots must survive appending.
    let routing = [
        raw(LD_MAP, 3, 0, 0, 0x89ab_cdef_u32 as i32),
        raw(0, 0, 0, 0, 0x1234_5678),
        raw(MOV_X, 0, 3, 0, 0),
        raw(JA, 0, 0, 1, 0),
        raw(CALL, 0, 0, 0, 1),
        raw(EXIT, 0, 0, 0, 0),
    ];
    for shadow in [false, true] {
        for two_calls in [false, true] {
            let mut b = GatewayBuilder::new();
            let end = b.target();
            b.route_call();
            b.jump(JEQ_K, 0, 0, 7, end);
            b.imm(0, 9);
            if two_calls {
                b.route_call();
            }
            b.bind(end);
            b.emit(EXIT, 0, 0, 0, 0);
            b.program.flags = 17;
            b.program.ifindex = 23;
            b.program.dns_shadow = !shadow;
            let program = b.finish(&routing, shadow).unwrap();

            // Both calls target the same route; the conditional skips to the wrapper EXIT.
            let (start, call_imm, jump_off) = if two_calls { (5, 4, 2) } else { (4, 3, 1) };
            let mut expected = vec![
                Insn::new(CALL, 0, 1, 0, call_imm),
                Insn::new(JEQ_K, 0, 0, jump_off, 7),
                Insn::new(MOV_K, 0, 0, 0, 9),
            ];
            if two_calls {
                expected.push(Insn::new(CALL, 0, 1, 0, 1));
            }
            expected.extend([
                Insn::new(EXIT, 0, 0, 0, 0),
                Insn::new(LD_MAP, 3, 0, 0, 0x89ab_cdef_u32 as i32),
                Insn::new(0, 0, 0, 0, 0x1234_5678),
                Insn::new(MOV_X, 0, 3, 0, 0),
                Insn::new(JA, 0, 0, 1, 0),
                Insn::new(CALL, 0, 0, 0, 1),
                Insn::new(EXIT, 0, 0, 0, 0),
            ]);
            assert_eq!(program.len, expected.len());
            assert_eq!(program.insns.len(), expected.len());
            for (pc, (actual, want)) in program.insns.iter().zip(expected).enumerate() {
                assert_eq!(
                    *actual, want,
                    "PC {pc}, two_calls={two_calls}, shadow={shadow}"
                );
            }
            assert_eq!((program.flags, program.ifindex), (17, 23));
            assert_eq!(program.dns_shadow, shadow);
            assert!(program.kfunc_btf.is_none());
            let route = program.routing_subprog.unwrap();
            assert_eq!(
                (route.insn_off, route.input_size, route.output_size),
                (start, 128, 376)
            );
            assert_eq!(
                route.func_info().map(|f| (f.insn_off, f.type_id)),
                [(0, 12), (start, 14)]
            );
        }
    }
}

#[test]
fn rejects_invalid_assembly_without_budget_fallback() {
    let exit = [raw(EXIT, 0, 0, 0, 0)];
    for shadow in [false, true] {
        invalid(
            GatewayBuilder::new(),
            &exit,
            shadow,
            &[],
            "missing gateway wrapper",
        );
        let mut b = GatewayBuilder::new();
        let unbound = b.target();
        b.goto(unbound);
        invalid(b, &exit, shadow, &[], "unresolved gateway branch");
        for insn in [
            Insn::new(EXIT, 0, 1, 0, 0),
            Insn::new(CALL, 1, 1, 0, 0),
            Insn::new(CALL, 0, 0, 0, 0),
            Insn::new(CALL, 0, 1, 1, 0),
            Insn::new(CALL, 0, 1, 0, 1),
        ] {
            let mut b = GatewayBuilder::new();
            b.program.insns.push(insn);
            invalid(b, &exit, shadow, &[0], "invalid gateway routing call");
        }
        let mut b = GatewayBuilder::new();
        b.emit(CALL, 0, 1, 0, 0);
        invalid(b, &exit, shadow, &[1], "invalid gateway routing call");
        let mut overflow = GatewayBuilder::new();
        for _ in 0..3 {
            overflow.route_call();
        }
        assert_eq!(
            overflow.finish(&exit, shadow).err().unwrap(),
            AssemblyError::Invalid("invalid gateway routing call")
        );
        for (routing, message) in [
            (vec![], "invalid gateway routing instruction count"),
            (
                vec![raw(MOV_K, 11, 0, 0, 0)],
                "invalid gateway routing register",
            ),
            (
                vec![raw(LD_MAP, 0, 0, 0, 1)],
                "invalid gateway routing immediate",
            ),
            (
                vec![raw(CALL, 0, 1, 0, 0)],
                "gateway routing may only call map lookup helpers",
            ),
            // PC 0 targets PC 2, the high half of the scalar at PC 1.
            (
                vec![
                    raw(JA, 0, 0, 1, 0),
                    raw(LD_MAP, 0, 0, 0, 1),
                    raw(0, 0, 0, 0, 2),
                    exit[0],
                ],
                "invalid gateway branch target",
            ),
        ] {
            let mut b = GatewayBuilder::new();
            b.emit(EXIT, 0, 0, 0, 0);
            invalid(b, &routing, shadow, &[], message);
        }
    }
}

#[test]
fn enforces_inclusive_branch_and_instruction_limits() {
    let exit = [raw(EXIT, 0, 0, 0, 0)];
    let pad = Insn::new(MOV_K, 0, 0, 0, 0);
    for shadow in [false, true] {
        for displacement in [32_767, 32_768] {
            let mut b = GatewayBuilder::new();
            let end = b.target();
            b.goto(end);
            b.program.insns.resize(displacement + 1, pad);
            b.bind(end);
            b.emit(EXIT, 0, 0, 0, 0);
            let result = b.finish(&exit, shadow);
            if displacement == 32_767 {
                let program = result.unwrap();
                assert_eq!(program.insns[0], Insn::new(JA, 0, 0, 32_767, 0));
                assert_eq!(program.insns[32_768], Insn::new(EXIT, 0, 0, 0, 0));
            } else {
                assert_eq!(
                    result.err().unwrap(),
                    AssemblyError::Budget("gateway branch exceeds i16")
                );
            }
        }
        // Include the one-slot routing suffix in the million-slot budget.
        for total in [1_000_000, 1_000_001] {
            let mut b = GatewayBuilder::new();
            b.program.insns.reserve_exact(total);
            b.program.insns.resize(total - 1, pad);
            let result = b.finish(&exit, shadow);
            if total == 1_000_000 {
                let program = result.unwrap();
                assert_eq!((program.len, program.insns.len()), (total, total));
                assert_eq!(program.insns[999_999], Insn::new(EXIT, 0, 0, 0, 0));
                assert_eq!(program.routing_subprog.unwrap().insn_off, 999_999);
            } else {
                assert_eq!(
                    result.err().unwrap(),
                    AssemblyError::Budget("gateway instruction count exceeds limit")
                );
            }
        }
    }
}

#[test]
fn cold_call_and_branch_land_after_scratch_release() {
    let exit = [raw(EXIT, 0, 0, 0, 0)];
    for (double, wrapper_slots) in [(false, 29), (true, 31)] {
        let mut b = GatewayBuilder::new();
        let done = b.target();
        b.goto(done);
        emit_cold_route_call(&mut b);
        let call = b.calls[0];
        release_dns_scratch(&mut b, double);
        b.bind(done);
        b.emit(EXIT, 0, 0, 0, 0);
        let program = b.finish(&exit, false).unwrap();
        assert_eq!(call, 25);
        assert_eq!(program.len, wrapper_slots + 1);
        assert_eq!(program.insns[0].off as usize + 1, wrapper_slots - 1);
        assert_eq!(program.insns[call].imm as usize + call + 1, wrapper_slots);
        assert_eq!(
            program.routing_subprog.unwrap().insn_off as usize,
            wrapper_slots
        );
    }
}

#[test]
fn backward_displacement_includes_negative_i16_limit() {
    let exit = [raw(EXIT, 0, 0, 0, 0)];
    for pc in [32_767, 32_768] {
        let mut b = GatewayBuilder::new();
        let first = b.target();
        b.bind(first);
        b.program.insns.resize(pc, Insn::new(MOV_K, 0, 0, 0, 0));
        b.goto(first);
        let result = b.finish(&exit, true);
        if pc == 32_767 {
            assert_eq!(result.unwrap().insns[pc].off, i16::MIN);
        } else {
            assert_eq!(
                result.err().unwrap(),
                AssemblyError::Budget("gateway branch exceeds i16")
            );
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn load_errors_preserve_precedence_and_shadow_reason() {
    use std::io;
    let exit = [raw(EXIT, 0, 0, 0, 0)];
    for shadow in [false, true] {
        let check = |mut b: GatewayBuilder,
                     routing: &[bpf_insn],
                     calls: &[usize],
                     message: &str,
                     budget: bool| {
            b.calls[..calls.len()].copy_from_slice(calls);
            b.call_count = calls.len();
            let error = b
                .finish(routing, shadow)
                .map_err(|e| e.into_load_error(shadow))
                .err()
                .unwrap();
            let tagged = shadow && budget;
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert_eq!(
                crate::gateway_dns_load_failure(&error),
                tagged.then_some("verifier_budget")
            );
            let source = error.get_ref().and_then(|e| e.source());
            assert_eq!(
                source.map(ToString::to_string),
                tagged.then(|| message.to_owned())
            );
            let prefix = if tagged { "verifier_budget: " } else { "" };
            assert_eq!(error.to_string(), format!("{prefix}{message}"));
        };
        // Each stage must win over a simultaneous failure at the next stage.
        let mut oversized = GatewayBuilder::new();
        oversized.program.insns.resize(1_000_000, Insn::default());
        check(
            oversized,
            &[raw(LD_MAP, 0, 0, 0, 0)],
            &[],
            "gateway instruction count exceeds limit",
            true,
        );
        check(
            GatewayBuilder::new(),
            &[],
            &[],
            "missing gateway wrapper",
            false,
        );
        let unbound = || {
            let mut b = GatewayBuilder::new();
            let target = b.target();
            b.goto(target);
            b
        };
        check(
            unbound(),
            &[],
            &[0],
            "invalid gateway routing instruction count",
            false,
        );
        check(
            unbound(),
            &exit,
            &[0],
            "invalid gateway routing call",
            false,
        );
        check(unbound(), &exit, &[], "unresolved gateway branch", false);
        let mut far = GatewayBuilder::new();
        let target = far.target();
        far.goto(target);
        far.program.insns.resize(32_769, Insn::default());
        far.bind(target);
        check(far, &exit, &[], "gateway branch exceeds i16", true);
    }
}
