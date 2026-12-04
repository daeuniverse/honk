Fixed

- QUIC connections to IP-addressed servers (for example a Hysteria2 node whose certificate carries an iPAddress SAN) no longer fail certificate verification; IP literals are verified against iPAddress SANs and are not sent as SNI.
