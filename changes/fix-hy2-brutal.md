Fixed

- Hysteria2 now honors `Hysteria-CC-RX: auto` and server limits on the base upload rate. Brutal can send up to 25% faster to compensate for packet loss.
- QUIC pauses data instead of closing the connection when delayed acknowledgments fill the packet budget.
