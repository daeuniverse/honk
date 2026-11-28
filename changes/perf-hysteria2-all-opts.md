Changed

- Optimize Hysteria2 UDP receive and send hot paths with zero-copy datagram demux, single-lock receive state, lazy fragmentation planning, stack-formatted IP targets, and zero-copy packet defragmentation.
- Precompute Salamander BLAKE2b-256 password prefix blocks and XOR payloads in 32-byte word chunks.
- Restore Linux GSO `sendmsg` and `recvmmsg` batching for Hysteria2 Salamander and port-hopping sockets, avoid locking hop state when port hopping is disabled, and share port lists via `Arc<[u16]>`.
