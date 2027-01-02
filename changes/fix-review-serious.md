Fixed

- VLESS Encryption rejects padding whose total length overflows, instead of crashing when it dials the node.
- YAML subscriptions with `%TAG` directives or excessive alias expansion are rejected, keeping the last valid body in use. Ordinary anchors and aliases still work.
- TUIC authentication and UDP-over-stream writes finish with their payload, so streams no longer fail when the server stops them after reading.
- gRPC over ordinary TLS sends the configured `sni` as `:authority`, so nodes behind a CDN work when their address is an IP.
