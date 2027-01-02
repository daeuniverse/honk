Changed

- Linux TUN can now relay supported TCP proxy streams and UDP sources directly on the packet worker, without changing the configured route.
- On Linux and Android, WireGuard tunnels and direct QUIC connections use shared I/O threads instead of a separate I/O loop per socket.
