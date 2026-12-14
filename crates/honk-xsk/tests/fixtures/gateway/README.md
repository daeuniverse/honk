# Physical Gateway slot fixtures

These are little-endian instruction streams, not loadable objects. Each slot is
`code: u8, regs: u8, off: i16, imm: i32`. `ingress_tests.rs` compares all slots,
including map operands and jump offsets, and reports the first differing PC.

The reference emitter is `e27f769b` (`honk-xsk`, Rust 1.100.0 test profile).
Isolated Linux arm64 and x86_64 guests produced identical streams with default
features and `host`. An observation-only test created real `GatewayMaps`, counter
and XSK maps and called `bpf::general::gateway::build` without loading or attaching.
The probe fixed the result of `tcp_state_offset()` to 37 instead of probing kernel
BTF. The kfunc IDs are explicit encoding inputs, not claims about a running kernel.

- One queue, ifindex 17, broadcast `192.0.2.255`, no arbitration or DNS maps.
- CT lookup/release IDs 713/729, both module offsets zero. VLAN cases use
  metadata kfunc 751. Routing suffix: `r0 = 1; exit`.
- Map operands by role: realms 3, counters 4, local root 5, hold 6, fragments 7,
  stats 8, scratch 9, mode flags 10, XSK 11. No fields were masked.
- `boot.bin` / `data.bin`: 2429 / 2474 slots. `boot-vlan.bin` / `data-vlan.bin`:
  2445 / 2526 slots. A WAN candidate without DNS maps reuses `data.bin`; its
  `dns_shadow` metadata must still differ.

Do not refresh from a candidate to make a comparison pass. Investigate the PC
and resource role against the reference before accepting any new instruction.
