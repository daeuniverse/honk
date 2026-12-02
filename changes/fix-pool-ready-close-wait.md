Fixed

- Ready TCP pool liveness probing now inspects TLS/batched `ObservedTcp` carriers and checks `SO_ERROR` plus `poll(POLLRDHUP)` before handing out pooled streams, preventing `CLOSE-WAIT` TLS 1.3 tunnels with queued post-handshake records from causing immediate client TLS EOF/ECONNRESET.
