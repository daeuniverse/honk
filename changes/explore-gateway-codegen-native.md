Internal

- Test the Gateway IPv4 branches, DNS epoch index, stack operations, cold routing-call setup, DNS scratch release and function BTF on Apple Silicon using the same Rust emitters as Linux.
- Run the same Gateway final assembly and structural routing tests on Apple Silicon and Linux. Keep resource checks and DNS failure classification on Linux.
- Compare full XDP boot and data instruction streams with pre-refactor Linux fixtures, including VLAN metadata and a WAN shadow candidate without DNS maps.
- Exercise full Host egress assembly and add test-only per-region instruction counts and annotated gateway disassembly.
