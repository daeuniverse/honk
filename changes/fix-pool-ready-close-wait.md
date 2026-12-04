Fixed

- Ready-pool liveness checks now detect idle peer-closed TLS tunnels (such as TLS 1.3 Trojan connections left in `CLOSE-WAIT` behind unread post-handshake records) before reuse, preventing immediate connection resets on checkout.
