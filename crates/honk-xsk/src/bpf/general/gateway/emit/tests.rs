use super::*;

// Pin the little-endian wire fields, not Insn::new or the emitter's opcode constants.
fn assert_slots(b: &GatewayBuilder, expected: &[(u8, u8, i16, i32)]) {
    use std::mem::offset_of;
    assert_eq!(size_of::<Insn>(), 8);
    assert_eq!(
        [
            offset_of!(Insn, code),
            offset_of!(Insn, regs),
            offset_of!(Insn, off),
            offset_of!(Insn, imm),
        ],
        [0, 1, 2, 4]
    );
    // Fragments append slots, but do not finalize the program or bind resources.
    let p = &b.program;
    assert_eq!((p.len, p.flags, p.ifindex), (0, 0, 0));
    assert!(!p.dns_shadow && p.routing_subprog.is_none() && p.kfunc_btf.is_none());
    let slots = &p.insns;
    assert!(!expected.is_empty());
    assert_eq!(slots.len(), expected.len());
    for (pc, (insn, &want)) in slots.iter().zip(expected).enumerate() {
        assert_eq!((insn.code, insn.regs, insn.off, insn.imm), want, "pc {pc}");
    }
}

#[test]
fn special_ipv4_preserves_broadcast_bytes_and_pending_targets() {
    let addresses: [_; 64] = std::array::from_fn(|i| Ipv4Addr::new(192, 0, 2 + i as u8, 255));
    let counts = [0, 1, 64].map(|n| {
        let mut b = GatewayBuilder::new();
        b.target(); // A hard-coded jump to label zero must not pass.
        let pass = b.target();
        special_ipv4(&mut b, &addresses[..n], pass);

        let mut expected = vec![(0x61, 0x60, 16, 0), (0x15, 0, 0, 0), (0x16, 0, 0, -1)];
        for address in &addresses[..n] {
            expected.push((0x16, 0, 0, i32::from_le_bytes(address.octets())));
        }
        expected.extend([(0x71, 0x60, 16, 0), (0x57, 0, 0, 0xf0), (0x15, 0, 0, 0xe0)]);
        assert_slots(&b, &expected);
        assert_eq!(b.labels, [None, None]);
        assert_eq!(pass.0, 1);
        let pcs = (1..=2 + n).chain([5 + n]);
        for (&(at, target), pc) in b.jumps.iter().zip(pcs) {
            assert_eq!((at, target.0), (pc, pass.0), "{n} broadcasts, pc {pc}");
        }
        (b.program.insns.len(), b.jumps.len())
    });
    assert_eq!(counts, [(6, 3), (7, 4), (70, 67)]);
}

#[test]
fn dns_epoch_index_encodes_four_words_and_three_folds() {
    let mut b = GatewayBuilder::new();
    emit_dns_epoch_index(&mut b);
    assert!(b.jumps.is_empty());
    assert_slots(
        &b,
        &[
            (0x61, 0xa0, -40, 0),
            (0x61, 0xa1, -36, 0),
            (0xac, 0x10, 0, 0),
            (0x61, 0xa1, -32, 0),
            (0xac, 0x10, 0, 0),
            (0x61, 0xa1, -28, 0),
            (0xac, 0x10, 0, 0),
            (0xbc, 0x01, 0, 0),
            (0x74, 0x01, 0, 16),
            (0xac, 0x10, 0, 0),
            (0xbc, 0x01, 0, 0),
            (0x74, 0x01, 0, 8),
            (0xac, 0x10, 0, 0),
            (0xbc, 0x01, 0, 0),
            (0x74, 0x01, 0, 6),
            (0xac, 0x10, 0, 0),
            (0x54, 0, 0, 63),
            (0x63, 0x0a, -164, 0),
        ],
    );
}

#[test]
fn dns_bytecode_retains_busy_until_the_final_exchange() {
    for (double_exchange, expected) in [(false, &[0][..]), (true, &[1, 0][..])] {
        let mut builder = GatewayBuilder::new();
        release_dns_scratch(&mut builder, double_exchange);
        let mut slots = vec![(0xb7, 1, 0, 0)];
        if double_exchange {
            slots.extend([(0xb7, 2, 0, 1), (0xdb, 0x28, 0, 0xe1)]);
        }
        slots.push((0xdb, 0x18, 0, 0xe1));
        assert_slots(&builder, &slots);
        let mut registers = [None; 11];
        let mut busy = 1;
        let mut writes = Vec::new();
        for insn in builder.program.insns {
            let dst = usize::from(insn.regs & 15);
            let src = usize::from(insn.regs >> 4);
            match insn.code {
                MOV_K => registers[dst] = Some(insn.imm),
                ATOMIC_ADD_DW => {
                    assert_eq!((dst, insn.off, insn.imm), (8, 0, XCHG));
                    let register = registers[src]
                        .as_mut()
                        .expect("uninitialized exchange source");
                    std::mem::swap(&mut busy, register);
                    writes.push(busy);
                }
                _ => panic!("unexpected DNS release instruction {insn:?}"),
            }
        }
        assert_eq!(writes, expected);
    }
}

#[test]
fn labels_count_both_scalar_slots_and_stack_operations() {
    let mut b = GatewayBuilder::new();
    b.imm(6, -1);
    b.target();
    let done = b.target();
    b.goto(done);
    b.constant(7, 0x8192_a3b4_c5d6_e7f8);
    b.address(2, -96);
    b.helper(1);
    b.copy(8, 12, 10, -80, 8);
    b.zero(-48, 8);
    b.copy(8, 8, 10, -80, 0);
    b.zero(-48, 0);
    b.bind(done);
    assert_slots(
        &b,
        &[
            (0xb7, 0x06, 0, -1),
            (0x05, 0, 0, 0),
            (0x18, 0x07, 0, 0xc5d6_e7f8u32 as i32),
            (0, 0, 0, 0x8192_a3b4u32 as i32),
            (0xbf, 0xa2, 0, 0),
            (0x07, 0x02, 0, -96),
            (0x85, 0, 0, 1),
            (0x61, 0xa0, -80, 0),
            (0x63, 0x08, 12, 0),
            (0x61, 0xa0, -76, 0),
            (0x63, 0x08, 16, 0),
            (0x62, 0x0a, -48, 0),
            (0x62, 0x0a, -44, 0),
        ],
    );
    assert_eq!(b.labels, [None, Some(13)]);
    assert!(matches!(b.jumps.as_slice(), [(1, Target(1))]));
}

#[test]
fn cold_route_call_clears_parser_history_before_passing_scratch() {
    let mut b = GatewayBuilder::new();
    b.imm(3, -1);
    emit_cold_route_call(&mut b);
    let mut expected = vec![(0xb7, 3, 0, -1)];
    for offset in [
        -248, -260, -264, -268, -272, -276, -256, -252, -308, -312, -320, -316,
    ] {
        expected.push((0x62, 10, offset, 0));
    }
    expected.extend((0..8).map(|reg| (0xb7, reg, 0, 0)));
    expected.extend([
        (0xbf, 0x81, 0, 0),
        (0x07, 1, 0, 8),
        (0xbf, 0x82, 0, 0),
        (0x07, 2, 0, 136),
        (0x85, 0x10, 0, 0),
    ]);
    assert_slots(&b, &expected);
    assert_eq!(&b.calls[..b.call_count], &[25]);
    assert!(b.labels.is_empty() && b.jumps.is_empty());
}
