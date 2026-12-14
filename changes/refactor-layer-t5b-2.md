Fixed

- Verify sniffed domains against eligible configured DNS fallback answers without filling shared caches or trusting a different address family after a retry.
- Preserve the proved source MAC for ordinary TC UDP routing and observation, request separate DNS and per-flow reply buffer sizes, and distinguish UDP policy blocks from connection failures in debug logs.
