# Gateway slot fixtures

`fixtures.rs` checks every little-endian slot (`code: u8, regs: u8, off: i16,
imm: i32`) without masking map operands or jump offsets. These are not loadable
objects. **Investigate the first differing PC; never refresh from the candidate
just to pass the test.**

## Linux references

The table identifies the pre-extraction source by Git tree, independent of commit
signatures. The Rust 1.100.0 probes ran in isolated arm64 and x86_64 guests with
both default features and `host`. They used real maps and fixed kernel layout
and kfunc inputs, without loading or attaching programs.

| Emitter | Pre-extraction source tree | Inputs in the current test suite |
|---|---|---|
| XDP and auxiliary | `e6322ba0bbbd3da7f2077f34a1d8179400f8d59b` | `gateway/ingress_tests.rs` |
| Host egress | `f0ca3497a39506501a3987a6491a34a99094d4c9` | `gateway/host/tests.rs` |

- XDP: one queue, ifindex 17, broadcast `192.0.2.255`, CT state offset 37,
  lookup/release IDs 713/729 at module index 0, VLAN kfunc 751. Routing returns 1.
  A WAN shadow candidate without DNS maps reuses `data.bin` with different metadata.
- Managed DNS uses `GatewayDnsMaps` and `GatewayArbitration`; auxiliary also uses
  a guest veth pair (realm 7). Both calls target the same routing suffix.
- Host uses realms 7 and 9, a veth pair and BTF-backed identity and decision
  socket storage. DNS streams are architecture-specific: arm64 emits an extra
  move and exchange, shifting later PCs and fixups.

## Inspect a mismatch

```sh
HONK_GATEWAY_DUMP=1 cargo test --locked -p honk-xsk --lib -- \
  --exact bpf::general::gateway::ingress_tests::physical_xdp_matches_linux_boot_and_data_slots \
  --nocapture > /tmp/honk-xdp-listing.txt
```

For managed DNS or Host substitute `bpf::general::gateway::ingress_tests::managed_dns_replay_targets_one_route_and_keeps_map_roles`
or `bpf::general::gateway::host::tests::host_framing_and_dns_match_linux_slots`.
Region ranges are half-open slot PCs. Logical counts skip `LD_IMM64` high slots;
`stack-refs` counts direct R10 operands, not verifier stack usage.
