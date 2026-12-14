# Gateway slot fixtures

These are little-endian instruction streams, not loadable objects. Each slot is
`code: u8, regs: u8, off: i16, imm: i32`. `ingress_tests.rs` compares all slots,
including map operands and jump offsets, and reports the first differing PC.

The reference emitter is `e27f769b` (`honk-xsk`, Rust 1.100.0 test profile).
Isolated Linux arm64 and x86_64 guests produced identical streams with default
features and `host`. An observation-only test created real `GatewayMaps`, counter
and XSK maps and called `bpf::general::gateway::build` or `build_auxiliary` without loading or attaching.
The probe fixed the result of `tcp_state_offset()` to 37 instead of probing kernel
BTF. The kfunc IDs are explicit encoding inputs, not claims about a running kernel.

- Physical: one queue, ifindex 17, broadcast `192.0.2.255`. Static cases have no arbitration or DNS maps.
- CT lookup/release IDs 713/729, both module offsets zero. VLAN cases use
  metadata kfunc 751. Routing suffix: `r0 = 1; exit`.
- Map operands by role: realms 3, counters 4, local root 5, hold 6, fragments 7,
  stats 8, scratch 9, mode flags 10, XSK 11. No fields were masked.
- `boot.bin` / `data.bin`: 2429 / 2474 slots. `boot-vlan.bin` / `data-vlan.bin`:
  2445 / 2526 slots. A WAN candidate without DNS maps reuses `data.bin`; its
  `dns_shadow` metadata must still differ.

The managed DNS cases use real `GatewayDnsMaps` (facts 12, epochs 13) and
`GatewayArbitration` (guards 14, control 15). The auxiliary probe also created
an `AuxDevicePair` for a guest-local veth pair (devices 18, gate 19, scratch 20),
realm 7 and no broadcasts. On x86_64 the managed XDP and auxiliary streams
contain 2979 and 4411 slots respectively. On arm64 they contain 2981 and 4413:
DNS scratch release needs an additional move and exchange. Both targets retain
two calls into a single routing suffix.

Do not refresh from a candidate to make a comparison pass. Investigate the PC
and resource role against the reference before accepting any new instruction.

## Host egress

The Host reference is `26e8a6d4`. The isolated Linux probe used two Host realms
(7 and 9), a guest veth pair, real Host/arbiter maps and two BTF-backed SK_STORAGE
maps (identity 26 and decision 27). The kernel layout and kfunc operands were
fixed inputs, as recorded in `host/tests.rs`. Static Ethernet, bare-IP and raw-IP
probe framing match across architectures. The raw-IP DNS replay case has a
separate stream per architecture. No programs were loaded or attached.
