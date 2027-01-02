Fixed

- Best-effort ECH discovery remembers a DNS timeout for five minutes again, so a resolver that ignores HTTPS queries no longer delays every dial by three seconds.
- WebSocket over ordinary TLS sends the configured `sni` as `Host` when `ws_host` is not set, as Xray does.
