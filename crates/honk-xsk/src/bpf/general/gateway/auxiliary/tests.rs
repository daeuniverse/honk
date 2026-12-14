use super::*;

fn builder() -> GatewayBuilder {
    let mut b = GatewayBuilder::new();
    b.auxiliary = Some(Ingress {
        devices: -1,
        gate: -1,
        realms: -1,
        scratch: -1,
        realm: 1,
    });
    b
}

fn emit_quote(cursor: i32, available: i32) -> GatewayBuilder {
    let mut b = builder();
    let bad = b.target();
    let done = b.target();
    b.load(LDX_W, 7, 9, SKB_DATA_END);
    b.load(LDX_W, 0, 9, SKB_LEN);
    b.store(STX_W, 10, FULL_LEN, 0);
    b.imm(0, cursor);
    b.rebase_cursor(bad);
    b.word(QUOTE_AVAILABLE, available);
    parse_ip(
        &mut b,
        true,
        true,
        &[],
        &ParseTargets {
            bad,
            later: bad,
            done,
            pass: bad,
            drop: bad,
        },
    );
    b.bind(done);
    b.prefix(4, INNER_REMAIN, bad);
    b.load(LDX_H, 0, 6, 0);
    b.emit(BE16, 0, 0, 0, 16);
    b.emit(EXIT, 0, 0, 0, 0);
    b.bind(bad);
    b.imm(0, -1);
    b.emit(EXIT, 0, 0, 0, 0);
    b
}

fn run(
    b: &GatewayBuilder,
    packet: &[u8],
    linear: usize,
    extend: bool,
    gso_size: u32,
) -> (i32, Vec<usize>) {
    run_skb(b, packet, linear, extend, gso_size, Some(&[]), 0)
}

const BROADCAST_ROOT: u64 = 101;
const BROADCAST_INNER: u64 = 102;

fn run_skb(
    b: &GatewayBuilder,
    packet: &[u8],
    linear: usize,
    extend: bool,
    gso_size: u32,
    broadcasts: Option<&[Ipv4Addr]>,
    network_header: u16,
) -> (i32, Vec<usize>) {
    let mut frame = [0; 512];
    let mut registers = [0; 11];
    registers[0] = SK_BUFF;
    registers[10] = frame.len() as u64;
    registers[9] = 9;
    execute(
        b,
        &mut registers,
        &mut frame,
        (packet, linear, extend, gso_size, broadcasts, network_header),
    )
}

const SK_BUFF: u64 = 100;
const AUTH_WORD: u64 = 103;
type Skb<'a> = (&'a [u8], usize, bool, u32, Option<&'a [Ipv4Addr]>, u16);

pub(in crate::bpf::general::gateway) fn execute(
    b: &GatewayBuilder,
    registers: &mut [u64; 11],
    frame: &mut [u8; 512],
    (packet, mut linear, extend, gso_size, broadcasts, network_header): Skb<'_>,
) -> (i32, Vec<usize>) {
    let mut base = 1024;
    let mut pulls = Vec::new();
    let mut pc = 0;
    loop {
        let i = b.program.insns[pc];
        let dst = usize::from(i.regs & 15);
        let src = usize::from(i.regs >> 4);
        let x = registers[dst];
        let y = registers[src];
        let k = i.imm as u64;
        let jump = match i.code {
            LDX_B | LDX_H | LDX_W => {
                registers[dst] = if src == 9 {
                    match i.off {
                        SKB_LEN => packet.len() as u64,
                        SKB_DATA => base,
                        SKB_DATA_END => base + linear as u64,
                        SKB_PROTOCOL => u64::from(0x0800u16.to_be()),
                        SKB_IFINDEX => 1,
                        20 => 0, // vlan_present
                        SKB_GSO_SIZE => u64::from(gso_size),
                        _ => panic!("unexpected skb read {i:?}"),
                    }
                } else if y == SK_BUFF {
                    match i.off {
                        10 => 0, // mac_header
                        12 => u64::from(network_header),
                        _ => panic!("unexpected sk_buff read {i:?}"),
                    }
                } else if y == AUTH_WORD {
                    assert_eq!(i.off, 0);
                    1
                } else {
                    let addr = y.checked_add_signed(i64::from(i.off)).unwrap();
                    let bytes = if src == 10 {
                        &frame[addr as usize..]
                    } else {
                        let at = addr.checked_sub(base).expect("invalidated packet pointer");
                        &packet[at as usize..linear]
                    };
                    match i.code {
                        LDX_B => u64::from(bytes[0]),
                        LDX_H => u64::from(u16::from_le_bytes(bytes[..2].try_into().unwrap())),
                        LDX_W => u64::from(u32::from_le_bytes(bytes[..4].try_into().unwrap())),
                        _ => unreachable!(),
                    }
                };
                false
            }
            ST_DW => {
                assert!(matches!(dst, 8 | 10));
                let at = x.checked_add_signed(i64::from(i.off)).unwrap() as usize;
                frame[at..at + 8].copy_from_slice(&k.to_le_bytes());
                false
            }
            ST_W | STX_W => {
                assert_eq!(dst, 10);
                let at = x.checked_add_signed(i64::from(i.off)).unwrap() as usize;
                let word = (if i.code == ST_W { k } else { y }) as u32;
                frame[at..at + 4].copy_from_slice(&word.to_le_bytes());
                false
            }
            LD_MAP => {
                assert_eq!(src, 1);
                registers[dst] = k;
                pc += 1;
                false
            }
            CALL if i.imm == 1 => {
                let key = registers[2] as usize;
                let bytes: [u8; 4] = frame[key..key + 4].try_into().unwrap();
                registers[0] = match registers[1] {
                    BROADCAST_ROOT => {
                        assert_eq!(bytes, [0; 4]);
                        if broadcasts.is_some() {
                            BROADCAST_INNER
                        } else {
                            0
                        }
                    }
                    BROADCAST_INNER => {
                        u64::from(broadcasts.unwrap().contains(&Ipv4Addr::from(bytes)))
                    }
                    u64::MAX => AUTH_WORD, // builder's admitted device, realm and gate
                    other => panic!("unexpected lookup map {other}"),
                };
                registers[1..=5].fill(u64::MAX);
                false
            }
            CALL => {
                assert_eq!(i.imm, SKB_PULL_DATA);
                assert_eq!(registers[1], registers[9]);
                let needed = registers[2] as usize;
                assert!(needed > linear && needed <= packet.len());
                pulls.push(needed);
                if extend {
                    linear = needed;
                }
                base += 1024;
                registers[1..=5].fill(u64::MAX);
                registers[0] = 0;
                false
            }
            JEQ_K => x == k,
            JEQ32_K => x as u32 == k as u32,
            JNE32_K => x as u32 != k as u32,
            0x1d => x == y, // BPF_JEQ | BPF_X
            JNE_K => x != k,
            JGT_K => x > k,
            JGE_K => x >= k,
            JLT_K => x < k,
            JSET_K => x & k != 0,
            JNE_X => x != y,
            JGT_X => x > y,
            JLE_X => x <= y,
            JLT_X => x < y,
            JA => true,
            EXIT => return (registers[0] as i32, pulls),
            _ => {
                registers[dst] = match i.code {
                    MOV_K => k,
                    MOV_X => y,
                    MOV32_X => u64::from(y as u32),
                    XOR32_X => u64::from(x as u32 ^ y as u32),
                    RSH32_K => u64::from(x as u32 >> k),
                    AND32_K => u64::from(x as u32 & k as u32),
                    ADD_K => x.wrapping_add(k),
                    AND_K => x & k,
                    LSH_K => x << k,
                    RSH_K => x >> k,
                    ADD_X => x + y,
                    SUB_X => x - y,
                    BE16 => u64::from((x as u16).to_be()),
                    _ => panic!("unexpected gateway test instruction {i:?}"),
                };
                false
            }
        };
        if jump {
            let target = b.jumps.iter().find(|(at, _)| *at == pc).unwrap().1;
            pc = b.labels[target.0].unwrap();
        } else {
            pc += 1;
        }
    }
}

#[test]
fn nonlinear_quote_pulls_only_required_ipv6_extension_and_port_prefixes() {
    let mut packet = [0u8; 116];
    let quote = &mut packet[64..];
    quote[0] = 0x60;
    quote[4..6].copy_from_slice(&1024u16.to_be_bytes());
    quote[40] = 17;
    quote[48..50].copy_from_slice(&443u16.to_be_bytes());
    let valid = emit_quote(64, 52);
    assert_eq!(run(&valid, &packet, 116, true, 0), (443, vec![]));
    assert_eq!(run(&valid, &packet, 104, true, 0), (443, vec![106, 116]));
    assert_eq!(run(&valid, &packet, 104, false, 0), (-1, vec![106]));
    assert_eq!(run(&valid, &packet[..115], 104, true, 0), (-1, vec![106]));
    let short_quote = emit_quote(64, 51);
    assert_eq!(run(&short_quote, &packet, 104, true, 0), (-1, vec![106]));
}

fn emit_ipv4(broadcasts: &[Ipv4Addr], verdict: i32) -> GatewayBuilder {
    emit_ipv4_frame(broadcasts, verdict, false, 0)
}

fn emit_ipv4_frame(broadcasts: &[Ipv4Addr], verdict: i32, host: bool, l2: i32) -> GatewayBuilder {
    let mut b = builder();
    let bad = b.target();
    let classified = b.target();
    let native = b.target();
    b.host_broadcasts = host.then_some(BROADCAST_ROOT as RawFd);
    b.word(L2_LEN, l2);
    b.word(IS_QUOTE, 0);
    b.load(LDX_W, 7, 9, SKB_DATA_END);
    b.load(LDX_W, 0, 9, SKB_LEN);
    b.store(STX_W, 10, FULL_LEN, 0);
    parse_ip(
        &mut b,
        false,
        false,
        broadcasts,
        &ParseTargets {
            bad,
            later: classified,
            done: classified,
            pass: native,
            drop: bad,
        },
    );
    b.bind(classified);
    b.word(VERDICT, verdict);
    check_endpoint_gso(&mut b, bad);
    b.imm(0, verdict);
    b.emit(EXIT, 0, 0, 0, 0);
    b.bind(native);
    b.imm(0, VERDICT_PASS);
    b.emit(EXIT, 0, 0, 0, 0);
    b.bind(bad);
    b.imm(0, VERDICT_DROP);
    b.emit(EXIT, 0, 0, 0, 0);
    b
}

fn udp_ip(destination: [u8; 4]) -> [u8; 44] {
    let mut packet = [0; 44];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&44u16.to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&[198, 51, 100, 4]);
    packet[16..20].copy_from_slice(&destination);
    packet[24..26].copy_from_slice(&24u16.to_be_bytes());
    packet
}

#[test]
fn aux_udp_gso_uses_endpoint_representation_checks_only_for_endpoint() {
    let mut packet = udp_ip([192, 0, 2, 9]);
    let endpoint = emit_ipv4(&[], VERDICT_ENDPOINT);
    let native = emit_ipv4(&[], VERDICT_PASS);
    let len = packet.len();
    assert_eq!(run(&endpoint, &packet, len, true, 8).0, VERDICT_ENDPOINT);
    assert_eq!(run(&native, &packet, len, true, 8).0, VERDICT_PASS);
    assert_eq!(
        run(&endpoint, &packet, len, true, u32::from(u16::MAX)).0,
        VERDICT_DROP,
    );

    for fragment in [0x2000u16, 1] {
        packet[6..8].copy_from_slice(&fragment.to_be_bytes());
        assert_eq!(run(&endpoint, &packet, len, true, 8).0, VERDICT_DROP);
        assert_eq!(run(&native, &packet, len, true, 8).0, VERDICT_PASS);
        assert_eq!(run(&endpoint, &packet, len, true, 0).0, VERDICT_ENDPOINT);
    }
}

#[test]
fn aux_directed_broadcasts_use_the_supplied_snapshot() {
    let destination = [192, 0, 2, 63];
    let exact = emit_ipv4(&[destination.into()], VERDICT_ENDPOINT);
    let empty = emit_ipv4(&[], VERDICT_ENDPOINT);
    let packet = udp_ip(destination);
    assert_eq!(run(&exact, &packet, packet.len(), true, 0).0, VERDICT_PASS);
    assert_eq!(
        run(&empty, &packet, packet.len(), true, 0).0,
        VERDICT_ENDPOINT,
    );
    let packet = udp_ip([192, 0, 2, 255]);
    assert_eq!(
        run(&exact, &packet, packet.len(), true, 0).0,
        VERDICT_ENDPOINT,
    );
}

#[test]
fn host_ipv4_length_excludes_ethernet_and_link_local_precedes_fragments() {
    let program = emit_ipv4_frame(&[], VERDICT_ENDPOINT, true, 14);
    let mut frame = vec![0; 14];
    frame.extend(udp_ip([192, 0, 2, 9]));
    assert_eq!(run(&program, &frame, 14, true, 1448).0, VERDICT_ENDPOINT);
    frame[16..18].copy_from_slice(&58u16.to_be_bytes());
    assert_eq!(run(&program, &frame, 14, true, 1448).0, VERDICT_DROP);
    frame[16..18].copy_from_slice(&44u16.to_be_bytes());
    frame[20..22].copy_from_slice(&1u16.to_be_bytes());
    frame[30..34].copy_from_slice(&[169, 254, 1, 2]);
    assert_eq!(run(&program, &frame, 14, true, 0).0, VERDICT_PASS);
}

#[test]
fn rawip_header_is_checked_before_the_measured_offset_is_committed() {
    let mut b = builder();
    let hook = b.auxiliary.unwrap();
    let next = b.target();
    let stale = b.target();
    let bad = b.target();
    super::super::host::frame_header(
        &mut b,
        crate::topology::HostFraming::RawIpProbe,
        (10, 12),
        hook,
        next,
        stale,
        bad,
    );
    let p = &b.program.insns;
    let at = |code, regs, off, imm| {
        p.iter()
            .position(|i| (i.code, i.regs, i.off, i.imm) == (code, regs, off, imm))
            .unwrap()
    };
    let zero = at(ST_W, 10, L2_LEN, 0);
    let vlan = at(LDX_W, 0x90, 20, 0);
    let ethertype = at(LDX_H, 0x65, 12, 0);
    let measured = at(ST_W, 10, L2_LEN, 14);
    assert!(zero < vlan && vlan < ethertype && ethertype < measured);
    for at in [vlan + 1, at(JNE_X, 0x50, 0, 0)] {
        assert!(
            b.jumps
                .iter()
                .any(|(pc, target)| *pc == at && target.0 == next.0)
        );
    }
}

fn rawip_record_program() -> GatewayBuilder {
    let mut b = builder();
    let hook = b.auxiliary.unwrap();
    let next = b.target();
    let bad = b.target();
    let capacity = b.target();
    let framing = crate::topology::HostFraming::RawIpProbe;
    super::super::host::frame_header(&mut b, framing, (10, 12), hook, next, bad, bad);
    // routing_call discards the parser's L2_LEN before returning to the Host epilogue.
    b.word(L2_LEN, 0);
    super::super::host::check_record_length(&mut b, framing, capacity);
    b.imm(0, VERDICT_ENDPOINT);
    b.emit(EXIT, 0, 0, 0, 0);
    for (target, result) in [(next, TCX_NEXT), (bad, TCX_DROP), (capacity, 0)] {
        b.bind(target);
        b.imm(0, result);
        b.emit(EXIT, 0, 0, 0, 0);
    }
    b
}

#[test]
fn rawip_capacity_counts_exactly_the_measured_ip_bytes() {
    let b = rawip_record_program();
    let mut packet = vec![0; 65_551];
    packet[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    for (offset, len, verdict) in [
        (0, 65_536, VERDICT_ENDPOINT),
        (0, 65_537, 0),
        (14, 65_550, VERDICT_ENDPOINT),
        (14, 65_551, 0),
    ] {
        assert_eq!(
            run_skb(&b, &packet[..len], len, true, 0, None, offset).0,
            verdict,
            "{offset}/{len}"
        );
    }
}

#[test]
fn rawip_nonlinear_header_pulls_only_a_complete_record_prefix() {
    let b = rawip_record_program();
    let mut packet = [0; 15];
    packet[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    assert_eq!(
        run_skb(&b, &packet, 8, true, 0, None, 14),
        (VERDICT_ENDPOINT, vec![14])
    );
    assert_eq!(
        run_skb(&b, &packet[..13], 8, true, 0, None, 14),
        (TCX_NEXT, vec![])
    );
    assert_eq!(
        run_skb(&b, &packet, 8, false, 0, None, 14),
        (TCX_DROP, vec![14])
    );
    packet[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
    assert_eq!(
        run_skb(&b, &packet, 8, true, 0, None, 14),
        (TCX_NEXT, vec![14])
    );
}

#[test]
fn host_broadcast_change_reaches_existing_program_before_fragment_lookup() {
    let program = emit_ipv4_frame(&[], VERDICT_ENDPOINT, true, 0);
    let destination = [192, 0, 2, 63];
    let mut packet = udp_ip(destination);
    packet[6..8].copy_from_slice(&1u16.to_be_bytes());
    let classify =
        |set: Option<&[Ipv4Addr]>| run_skb(&program, &packet, packet.len(), true, 0, set, 0).0;
    assert_eq!(classify(Some(&[destination.into()])), VERDICT_PASS);
    assert_eq!(classify(Some(&[])), VERDICT_ENDPOINT);
    assert_eq!(classify(None), VERDICT_DROP);
}
