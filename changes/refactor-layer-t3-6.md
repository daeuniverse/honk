Added

- Proxy chains and group exits can reach Hysteria2, TUIC and Juicity through a preceding UDP proxy. Application proxies resolve the QUIC server name, including with Hysteria2 port hopping and Salamander obfuscation. A WireGuard entry requires a numeric or explicitly pinned server address. Neither path falls back to a direct connection.
