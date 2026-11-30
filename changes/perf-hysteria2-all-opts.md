Changed

- Optimize Hysteria2 UDP receive and send hot paths with zero-copy single-fragment datagram demux and defragmentation, single-lock receive state, and lazy fragmentation planning while keeping multi-fragment reassembly memory strictly bounded.
- Precompute Salamander BLAKE2b-256 password prefix blocks and XOR payloads in 32-byte word chunks while redacting the password from debug output.
- Enable Linux UDP GSO `sendmsg` (capped at 16 segments and 65,507 bytes per batch with automatic single-packet fallback) and `recvmmsg` batching on Hysteria2 Salamander and port-hopping sockets, and avoid port-hopping lock overhead when hopping is disabled.
