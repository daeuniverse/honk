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
