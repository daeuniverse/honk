Fixed

- Keep unrelated QUIC streams and routed DNS connections usable after a packet-local refusal, an oversized datagram or a cancelled HTTP/3 request. Preserve the HTTP status, stream reset reason and actual request-submission outcome.
- Use current Hysteria2 datagram limits, honor the DNS TLS profile, and exclude connection cleanup from QUIC probe latency.
- Fall back from unsupported UDP segmentation and allow IPv4 peers on mixed-family WireGuard sockets without changing host settings.
