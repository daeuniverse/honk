Fixed

- The connection pool discards idle TLS tunnels closed by the peer even when unread TLS records precede the TCP FIN on Linux and Android.
- QUIC clients verify IP addresses against `iPAddress` subject alternative names without sending them as SNI, including bracketed IPv6 addresses from share links.
- REALITY reports client version 1.8.2 so servers requiring that minimum version accept the connection.
